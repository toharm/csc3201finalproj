package chat;

import chat.Certifier.IdentityCertificate;
import chat.Handshake.Session;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Instant;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;

public final class Client implements AutoCloseable {
    public static final int MAX_MESSAGE_BYTES = 65_536;
    private final String userId;
    private final String expectedPeer;
    private final KeyPair identityKeyPair;
    private final IdentityCertificate ownCertificate;
    private final PublicKey trustedCertifierPublicKey;
    private Socket socket;
    private DataInputStream in;
    private DataOutputStream out;
    private Session session;
    private long outgoingSequence;
    private long incomingSequence;
    private volatile boolean closed;

    public Client(String userId, String expectedPeer, KeyPair identityKeyPair,
                  IdentityCertificate ownCertificate, PublicKey trustedCertifierPublicKey) {
        this.userId = userId;
        this.expectedPeer = expectedPeer;
        this.identityKeyPair = identityKeyPair;
        this.ownCertificate = ownCertificate;
        this.trustedCertifierPublicKey = trustedCertifierPublicKey;
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        if (args.length == 3 && args[0].equals("keygen")) {
            generateIdentity(args[1], Path.of(args[2]));
            return;
        }
        if (args.length < 4 || args.length > 6) {
            System.out.println("Client keygen <username> <new-identity-directory>\n"
                    + "Client <username> <identity-directory> <expected-peer> <trusted-issuer-public.der> [host=127.0.0.1] [port=5000]");
            return;
        }
        Path directory = Path.of(args[1]);
        KeyPair pair = new KeyPair(Certifier.readPublicKey(directory.resolve("public.der")),
                Certifier.readPrivateKey(directory.resolve("private.pk8")));
        IdentityCertificate certificate = IdentityCertificate.decode(
                Certifier.readLimited(directory.resolve("identity.cert"), 8192));
        String host = args.length > 4 ? args[4] : "127.0.0.1";
        int port = args.length > 5 ? Integer.parseInt(args[5]) : Server.LISTENING_PORT;
        try (Client client = new Client(args[0], args[2], pair, certificate,
                Certifier.readPublicKey(Path.of(args[3])))) {
            client.connect(host, port);
            System.out.println("Connected; waiting for " + client.expectedPeer + ".");
            client.startSession();
            System.out.println("Secure session ready with " + client.expectedPeer + ". Type OVER or /quit to exit.");
            Thread.startVirtualThread(() -> {
                BufferedReader terminal = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
                try {
                    String message;
                    while (!client.closed && (message = terminal.readLine()) != null) {
                        if (message.equals("OVER") || message.equals("/quit")) break;
                        client.sendMessage(message);
                    }
                } catch (IOException | GeneralSecurityException e) {
                    if (!client.closed) System.err.println("Send failed: " + e.getMessage());
                } finally {
                    try { client.close(); } catch (IOException ignored) { /* ignore error while closing */ }
                }
            });
            client.receiveLoop();
        }
    }

    /**
     * Create RSA identity keys and a signed request for certifier approval
     * @param username name requested by client
     * @param directory new directory for keys and request
     */
    public static void generateIdentity(String username, Path directory)
            throws IOException, GeneralSecurityException {
        Certifier.require(Certifier.validName(username), "Use 1-32 letters, digits, underscores, or hyphens");
        Files.createDirectory(directory);
        KeyPair pair = Certifier.generateKeyPair();
        byte[] publicBytes = pair.getPublic().getEncoded();
        byte[] proof = Certifier.sign(pair.getPrivate(), Certifier.enrollmentBytes(username, publicBytes));
        Certifier.writeNew(directory.resolve("private.pk8"), pair.getPrivate().getEncoded(), true);
        Certifier.writeNew(directory.resolve("public.der"), publicBytes, false);
        Certifier.writeNew(directory.resolve("request.bin"), Handshake.encode(out -> {
            Handshake.writeString(out, username);
            Handshake.writeBytes(out, publicBytes);
            Handshake.writeBytes(out, proof);
        }), false);
        System.out.println("Created identity request for " + username + ". Give request.bin to the certifier for approval.");
    }

    /**
     * Connect to server and prove possession of identity private key
     * @param host server address
     * @param port server port
     */
    public void connect(String host, int port) throws IOException, GeneralSecurityException {
        Certifier.require(socket == null && !closed, "Client instances connect only once");
        Certifier.require(Certifier.validName(expectedPeer) && !expectedPeer.equals(userId), "Invalid expected peer");
        PublicKey certifiedKey = Certifier.verifyCertificate(ownCertificate, trustedCertifierPublicKey, userId, Instant.now());
        Certifier.require(MessageDigest.isEqual(certifiedKey.getEncoded(), identityKeyPair.getPublic().getEncoded()),
                "Identity key does not match certificate");
        /* Check private key matches the certified public key */
        byte[] localChallenge = new Handshake(new SecureRandom()).randomBytes(32);
        Certifier.verify(certifiedKey, localChallenge, Certifier.sign(identityKeyPair.getPrivate(), localChallenge));
        socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host, port), 10_000);
            socket.setSoTimeout(120_000);
            in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            byte[] challenge = Handshake.readFrame(in, Handshake.CHALLENGE);
            Certifier.require(challenge.length == 32, "Invalid registration challenge");
            byte[] certificate = ownCertificate.encode();
            byte[] proof = Certifier.sign(identityKeyPair.getPrivate(),
                    Handshake.registrationBytes(challenge, certificate, expectedPeer));
            Handshake.writeFrame(out, Handshake.AUTH, Handshake.encode(writer -> {
                Handshake.writeBytes(writer, certificate);
                Handshake.writeString(writer, expectedPeer);
                Handshake.writeBytes(writer, proof);
            }));
        } catch (IOException | GeneralSecurityException e) {
            close();
            throw e;
        }
    }

    public void startSession() throws IOException, GeneralSecurityException {
        Certifier.require(socket != null && !closed && session == null, "No new connected session available");
        try {
            session = new Handshake(new SecureRandom()).establishSession(in, out, identityKeyPair,
                    ownCertificate, trustedCertifierPublicKey, expectedPeer);
            socket.setSoTimeout(0);
        } catch (IOException | GeneralSecurityException e) {
            close();
            throw e;
        }
    }

    /**
     * Encrypt message, attach HMAC, sign packet, and send to server
     * @param message text entered by user
     */
    public synchronized void sendMessage(String message) throws IOException, GeneralSecurityException {
        Certifier.require(session != null && !closed, "No confirmed session");
        try {
            requireCurrentIdentities();
            byte[] plaintext = message.getBytes(StandardCharsets.UTF_8);
            Certifier.require(plaintext.length <= MAX_MESSAGE_BYTES, "Message exceeds 64 KiB UTF-8 limit");
            Certifier.require(outgoingSequence < Long.MAX_VALUE, "Outgoing sequence exhausted; establish a new session");
            long sequence = outgoingSequence++;
            byte[] iv = ivFor(sequence);
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, session.sendEncryption(), new IvParameterSpec(iv));
            byte[] ciphertext = cipher.doFinal(plaintext);
            byte[] authenticated = authenticationBytes(Handshake.VERSION, session.id(), userId,
                    expectedPeer, sequence, iv, ciphertext);
            byte[] tag = Handshake.mac(session.sendHmac(), authenticated);
            byte[] signature = Certifier.sign(identityKeyPair.getPrivate(), signatureBytes(authenticated, tag));
            ChatMessage packet = new ChatMessage(Handshake.VERSION, session.id(), userId, expectedPeer,
                    sequence, iv, ciphertext, tag, signature);
            Handshake.writeFrame(out, Handshake.CHAT, packet.encode());
        } catch (IOException | GeneralSecurityException e) {
            // sequence may already be used; close instead of retrying
            close();
            throw e;
        }
    }

    public void receiveLoop() throws IOException, GeneralSecurityException {
        Certifier.require(session != null, "No confirmed session");
        try {
            while (!closed) {
                ChatMessage message = ChatMessage.decode(Handshake.readFrame(in, Handshake.CHAT));
                System.out.println(expectedPeer + ": " + processMessage(message));
            }
        } catch (EOFException e) {
            System.out.println("Peer disconnected.");
        } catch (SocketException e) {
            if (!closed) throw e;
        } finally {
            close();
        }
    }

    /**
     * Verify signature and HMAC, check for replay, then decrypt message
     * @param message packet received from server
     * @return decrypted text
     */
    synchronized String processMessage(ChatMessage message) throws IOException, GeneralSecurityException {
        Certifier.require(session != null && !closed, "No confirmed session");
        requireCurrentIdentities();
        message.verifySignature(session.peerPublicKey());
        byte[] expectedTag = Handshake.mac(session.receiveHmac(), message.authenticationBytes());
        Certifier.require(MessageDigest.isEqual(expectedTag, message.authenticationTag()), "HMAC verification failed");
        message.checkContext(session.id(), expectedPeer, userId, incomingSequence);
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, session.receiveEncryption(), new IvParameterSpec(message.iv()));
        String plaintext = Handshake.decodeUtf8(cipher.doFinal(message.ciphertext()));
        incomingSequence++;
        return plaintext;
    }

    private void requireCurrentIdentities() throws GeneralSecurityException {
        Instant now = Instant.now();
        Certifier.require(now.isBefore(ownCertificate.expiresAt()) && now.isBefore(session.peerExpiresAt()),
                "An identity record has expired");
    }

    /**
     * Build CTR IV from message sequence and starting block counter
     * First 64 bits hold sequence; last 64 bits start at zero.
     * 64 KiB limit keeps each message within its own counter range.
     * @param sequence message number for this direction
     * @return 16-byte IV
     */
    static byte[] ivFor(long sequence) throws GeneralSecurityException {
        Certifier.require(sequence >= 0 && sequence < Long.MAX_VALUE, "Invalid sequence number");
        return ByteBuffer.allocate(16).putLong(sequence).putLong(0).array();
    }

    private static byte[] authenticationBytes(int version, byte[] sessionId, String sender, String recipient,
                                               long sequence, byte[] iv, byte[] ciphertext) throws IOException {
        return Handshake.encode(out -> {
            Handshake.writeString(out, "chat-authentication/v1");
            out.writeInt(version);
            out.writeInt(Handshake.CHAT);
            Handshake.writeBytes(out, sessionId);
            Handshake.writeString(out, sender);
            Handshake.writeString(out, recipient);
            out.writeLong(sequence);
            Handshake.writeBytes(out, iv);
            Handshake.writeBytes(out, ciphertext);
        });
    }

    private static byte[] signatureBytes(byte[] authenticated, byte[] tag) throws IOException {
        return Handshake.encode(out -> {
            Handshake.writeString(out, "chat-signature/v1");
            Handshake.writeBytes(out, authenticated);
            Handshake.writeBytes(out, tag);
        });
    }

    public record ChatMessage(int protocolVersion, byte[] sessionId, String senderId, String recipientId,
                              long sequenceNumber, byte[] iv, byte[] ciphertext, byte[] authenticationTag,
                              byte[] senderSignature) {
        public ChatMessage {
            if (protocolVersion != Handshake.VERSION || sessionId.length != 32
                    || !Certifier.validName(senderId) || !Certifier.validName(recipientId)
                    || sequenceNumber < 0 || iv.length != 16 || ciphertext.length > MAX_MESSAGE_BYTES
                    || authenticationTag.length != 32 || senderSignature.length != 384) {
                throw new IllegalArgumentException("Invalid chat message fields");
            }
            sessionId = sessionId.clone();
            iv = iv.clone();
            ciphertext = ciphertext.clone();
            authenticationTag = authenticationTag.clone();
            senderSignature = senderSignature.clone();
        }
        @Override public byte[] sessionId() { return sessionId.clone(); }
        @Override public byte[] iv() { return iv.clone(); }
        @Override public byte[] ciphertext() { return ciphertext.clone(); }
        @Override public byte[] authenticationTag() { return authenticationTag.clone(); }
        @Override public byte[] senderSignature() { return senderSignature.clone(); }

        byte[] authenticationBytes() throws IOException {
            return Client.authenticationBytes(protocolVersion, sessionId, senderId, recipientId,
                    sequenceNumber, iv, ciphertext);
        }

        public void verifySignature(PublicKey key) throws IOException, GeneralSecurityException {
            Certifier.verify(key, signatureBytes(authenticationBytes(), authenticationTag), senderSignature);
        }

        /**
         * Check session, users, sequence, and IV before accepting message
         * @param expectedSession current session ID
         * @param expectedSender expected sending user
         * @param expectedRecipient expected receiving user
         * @param expectedSequence next message number
         */
        public void checkContext(byte[] expectedSession, String expectedSender, String expectedRecipient,
                                 long expectedSequence) throws GeneralSecurityException {
            Certifier.require(MessageDigest.isEqual(sessionId, expectedSession)
                    && senderId.equals(expectedSender) && recipientId.equals(expectedRecipient), "Wrong message context");
            Certifier.require(sequenceNumber == expectedSequence && sequenceNumber < Long.MAX_VALUE,
                    "Replay or unexpected sequence number");
            Certifier.require(MessageDigest.isEqual(iv, ivFor(sequenceNumber)), "Unexpected CTR IV");
        }

        public byte[] encode() throws IOException {
            return Handshake.encode(out -> {
                out.writeInt(protocolVersion);
                Handshake.writeBytes(out, sessionId);
                Handshake.writeString(out, senderId);
                Handshake.writeString(out, recipientId);
                out.writeLong(sequenceNumber);
                Handshake.writeBytes(out, iv);
                Handshake.writeBytes(out, ciphertext);
                Handshake.writeBytes(out, authenticationTag);
                Handshake.writeBytes(out, senderSignature);
            });
        }

        public static ChatMessage decode(byte[] bytes) throws IOException {
            try (DataInputStream in = Handshake.reader(bytes)) {
                ChatMessage message = new ChatMessage(in.readInt(), Handshake.readBytes(in, 32),
                        Handshake.readName(in), Handshake.readName(in), in.readLong(),
                        Handshake.readBytes(in, 16), Handshake.readBytes(in, MAX_MESSAGE_BYTES),
                        Handshake.readBytes(in, 32), Handshake.readBytes(in, 384));
                Handshake.requireEnd(in);
                return message;
            } catch (IllegalArgumentException e) {
                throw new IOException("Invalid chat message", e);
            }
        }
    }

    @Override public void close() throws IOException {
        closed = true;
        if (socket != null) socket.close();
    }
}
