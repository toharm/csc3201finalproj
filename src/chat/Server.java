package chat;

import chat.Certifier.IdentityCertificate;
import chat.Handshake.Role;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Instant;

/**
 * source for socket prog: https://www.geeksforgeeks.org/java/socket-programming-in-java/
 */
public final class Server implements AutoCloseable {
    public static final int LISTENING_PORT = 5000;
    private final int port;
    private final String bindAddress;
    private final PublicKey trustedCertifierPublicKey;
    private ServerSocket serverSocket;
    private Connection first;
    private Connection second;

    public Server(int port, String bindAddress, PublicKey trustedCertifierPublicKey) {
        this.port = port;
        this.bindAddress = bindAddress;
        this.trustedCertifierPublicKey = trustedCertifierPublicKey;
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        if (args.length < 1 || args.length > 3) {
            System.out.println("Server <trusted-issuer-public.der> [port=5000] [bind-address=127.0.0.1]");
            return;
        }
        int port = args.length > 1 ? Integer.parseInt(args[1]) : LISTENING_PORT;
        String address = args.length > 2 ? args[2] : "127.0.0.1";
        try (Server server = new Server(port, address, Certifier.readPublicKey(Path.of(args[0])))) {
            server.start();
        }
    }

    /**
     * Accept two clients, complete handshake, and relay messages in both directions
     * Server stops when this conversation ends.
     */
    public void start() throws IOException, GeneralSecurityException {
        try {
            serverSocket = new ServerSocket();
            serverSocket.bind(new InetSocketAddress(bindAddress, port), 2);
            serverSocket.setSoTimeout(120_000);
            System.out.println("Listening on " + bindAddress + ":" + serverSocket.getLocalPort());
            first = authenticateClient(serverSocket.accept());
            System.out.println("Authenticated " + first.certificate.subject() + "; waiting for second client.");
            second = authenticateClient(serverSocket.accept());
            serverSocket.close();
            Certifier.require(!first.certificate.subject().equals(second.certificate.subject()), "Duplicate identity");
            Certifier.require(first.expectedPeer.equals(second.certificate.subject())
                    && second.expectedPeer.equals(first.certificate.subject()), "Clients do not expect each other");
            byte[] sessionId = relayHandshake();
            first.socket.setSoTimeout(0);
            second.socket.setSoTimeout(0);
            System.out.println("Session ready; verifying signed messages.");
            Thread a = Thread.startVirtualThread(() -> relay(first, second, sessionId));
            Thread b = Thread.startVirtualThread(() -> relay(second, first, sessionId));
            try {
                a.join();
                b.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("Server interrupted", e);
            }
        } finally {
            close();
        }
    }

    /**
     * Check identity record and signature over a fresh server challenge
     * @param socket accepted client connection
     * @return connection with verified identity
     */
    private Connection authenticateClient(Socket socket) throws IOException, GeneralSecurityException {
        try {
            socket.setSoTimeout(120_000);
            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            byte[] challenge = new Handshake(new SecureRandom()).randomBytes(32);
            Handshake.writeFrame(out, Handshake.CHALLENGE, challenge);
            try (DataInputStream auth = Handshake.reader(Handshake.readFrame(in, Handshake.AUTH))) {
                byte[] certificateBytes = Handshake.readBytes(auth, 8192);
                String expectedPeer = Handshake.readName(auth);
                byte[] signature = Handshake.readBytes(auth, 384);
                Handshake.requireEnd(auth);
                IdentityCertificate certificate = IdentityCertificate.decode(certificateBytes);
                PublicKey key = Certifier.verifyCertificate(certificate, trustedCertifierPublicKey,
                        certificate.subject(), Instant.now());
                Certifier.verify(key, Handshake.registrationBytes(challenge, certificateBytes, expectedPeer), signature);
                return new Connection(socket, in, out, certificate, key, expectedPeer);
            }
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            try { socket.close(); } catch (IOException closeError) { e.addSuppressed(closeError); }
            throw e;
        }
    }

    /**
     * Exchange handshake data and verify client signatures
     * Only clients derive encryption and HMAC keys.
     * @return session ID from signed transcript
     */
    private byte[] relayHandshake() throws IOException, GeneralSecurityException {
        byte[] nonce = new Handshake(new SecureRandom()).randomBytes(32);
        sendPair(first, second, 0, nonce);
        sendPair(second, first, 1, nonce);
        Handshake.Hello a = Handshake.Hello.decode(Handshake.readFrame(first.in, Handshake.HELLO));
        Handshake.Hello b = Handshake.Hello.decode(Handshake.readFrame(second.in, Handshake.HELLO));
        Handshake.writeFrame(first.out, Handshake.HELLO, b.encode());
        Handshake.writeFrame(second.out, Handshake.HELLO, a.encode());
        byte[] transcript = Handshake.transcript(nonce, first.certificate.encode(), a, second.certificate.encode(), b);
        byte[] sessionId = Handshake.hash(transcript);
        byte[] aSignature = Handshake.readFrame(first.in, Handshake.SIGNED);
        byte[] bSignature = Handshake.readFrame(second.in, Handshake.SIGNED);
        Certifier.verify(first.publicKey, transcript, aSignature);
        Certifier.verify(second.publicKey, transcript, bSignature);
        Handshake.writeFrame(first.out, Handshake.SIGNED, bSignature);
        Handshake.writeFrame(second.out, Handshake.SIGNED, aSignature);

        /* Verify signatures on confirmation tags; clients check the HMACs */
        byte[] aConfirmation = Handshake.readFrame(first.in, Handshake.CONFIRM);
        byte[] bConfirmation = Handshake.readFrame(second.in, Handshake.CONFIRM);
        Handshake.verifyConfirmation(aConfirmation, first.publicKey, sessionId, Role.INITIATOR);
        Handshake.verifyConfirmation(bConfirmation, second.publicKey, sessionId, Role.RESPONDER);
        Handshake.writeFrame(first.out, Handshake.CONFIRM, bConfirmation);
        Handshake.writeFrame(second.out, Handshake.CONFIRM, aConfirmation);
        byte[] aReady = Handshake.readFrame(first.in, Handshake.READY);
        byte[] bReady = Handshake.readFrame(second.in, Handshake.READY);
        Certifier.verify(first.publicKey, Handshake.readyBytes(sessionId, Role.INITIATOR), aReady);
        Certifier.verify(second.publicKey, Handshake.readyBytes(sessionId, Role.RESPONDER), bReady);
        Handshake.writeFrame(first.out, Handshake.READY, bReady);
        Handshake.writeFrame(second.out, Handshake.READY, aReady);
        return sessionId;
    }

    private static void sendPair(Connection recipient, Connection peer, int role, byte[] nonce) throws IOException {
        Handshake.writeFrame(recipient.out, Handshake.PAIRED, Handshake.encode(out -> {
            out.writeInt(role);
            Handshake.writeBytes(out, nonce);
            Handshake.writeBytes(out, peer.certificate.encode());
        }));
    }

    /**
     * Verify signatures and sequence numbers before forwarding messages
     * Close both connections if either disconnects or sends invalid data.
     * @param sender connection to read from
     * @param recipient connection to write to
     * @param sessionId current conversation
     */
    private void relay(Connection sender, Connection recipient, byte[] sessionId) {
        long expectedSequence = 0;
        try {
            while (true) {
                Client.ChatMessage message = Client.ChatMessage.decode(Handshake.readFrame(sender.in, Handshake.CHAT));
                Certifier.require(Instant.now().isBefore(sender.certificate.expiresAt()), "Sender identity expired");
                message.verifySignature(sender.publicKey);
                message.checkContext(sessionId, sender.certificate.subject(), recipient.certificate.subject(), expectedSequence);
                expectedSequence++;
                Handshake.writeFrame(recipient.out, Handshake.CHAT, message.encode());
                System.out.println("Verified " + sender.certificate.subject() + " message " + message.sequenceNumber());
            }
        } catch (EOFException e) {
            System.out.println("Client disconnected.");
        } catch (SocketException e) {
            if (!sender.socket.isClosed()) System.err.println("Connection ended: " + e.getMessage());
        } catch (IOException | GeneralSecurityException e) {
            System.err.println("Rejected message: " + e.getMessage());
        } finally {
            closeConnection(sender);
            closeConnection(recipient);
        }
    }

    @Override public void close() throws IOException {
        closeConnection(first);
        closeConnection(second);
        if (serverSocket != null) serverSocket.close();
    }

    private static void closeConnection(Connection connection) {
        if (connection != null) {
            try { connection.socket.close(); } catch (IOException ignored) { /* ignore */ }
        }
    }

    private record Connection(Socket socket, DataInputStream in, DataOutputStream out,
                              IdentityCertificate certificate, PublicKey publicKey, String expectedPeer) { }
}
