package chat;

import chat.Certifier.IdentityCertificate;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Arrays;
import javax.crypto.KDF;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;

public final class Handshake {
    static final int VERSION = 1;
    static final int CHALLENGE = 1, AUTH = 2, PAIRED = 3, HELLO = 4, SIGNED = 5,
            CONFIRM = 6, READY = 7, CHAT = 8;
    static final int MAX_FRAME_SIZE = 1_048_576;
    private final SecureRandom random;

    public Handshake(SecureRandom random) {
        this.random = random;
    }

    public enum Role { INITIATOR, RESPONDER }

    public record Session(byte[] id, String localId, String peerId, PublicKey peerPublicKey,
                          Instant peerExpiresAt, SecretKey sendEncryption, SecretKey sendHmac,
                          SecretKey receiveEncryption, SecretKey receiveHmac) {
        public Session { id = id.clone(); }
        @Override public byte[] id() { return id.clone(); }
        @Override public String toString() { return "Session[" + localId + " <-> " + peerId + "]"; }
    }

    /**
     * Authenticate peer, derive shared keys, and confirm both sides agree
     * Uses client streams until handshake finishes; chat reader starts afterward.
     * @param in input from relay
     * @param out output to relay
     * @param identity local identity key pair
     * @param ownCertificate local signed identity record
     * @param trustedIssuer certifier public key
     * @param expectedPeer expected peer username
     * @return confirmed session and directional keys
     */
    public Session establishSession(DataInputStream in, DataOutputStream out, KeyPair identity,
                                    IdentityCertificate ownCertificate, PublicKey trustedIssuer,
                                    String expectedPeer) throws IOException, GeneralSecurityException {
        boolean initiator;
        byte[] pairNonce;
        byte[] peerCertificateBytes;
        try (DataInputStream paired = reader(readFrame(in, PAIRED))) {
            int role = paired.readInt();
            Certifier.require(role == 0 || role == 1, "Invalid handshake role");
            initiator = role == 0;
            pairNonce = readBytes(paired, 32);
            peerCertificateBytes = readBytes(paired, 8192);
            requireEnd(paired);
        }
        Certifier.require(pairNonce.length == 32, "Invalid pairing nonce");
        IdentityCertificate peerCertificate = IdentityCertificate.decode(peerCertificateBytes);
        PublicKey peerKey = Certifier.verifyCertificate(peerCertificate, trustedIssuer, expectedPeer, Instant.now());
        Certifier.require(!expectedPeer.equals(ownCertificate.subject()), "Cannot chat with own identity");

        KeyPairGenerator generator = KeyPairGenerator.getInstance("X25519");
        generator.initialize(NamedParameterSpec.X25519, random);
        KeyPair ephemeral = generator.generateKeyPair();
        Hello localHello = new Hello(ephemeral.getPublic().getEncoded(), randomBytes(32));
        writeFrame(out, HELLO, localHello.encode());
        Hello peerHello = Hello.decode(readFrame(in, HELLO));
        byte[] ownCertificateBytes = ownCertificate.encode();
        byte[] transcript = initiator
                ? transcript(pairNonce, ownCertificateBytes, localHello, peerCertificateBytes, peerHello)
                : transcript(pairNonce, peerCertificateBytes, peerHello, ownCertificateBytes, localHello);
        byte[] sessionId = hash(transcript);
        writeFrame(out, SIGNED, Certifier.sign(identity.getPrivate(), transcript));
        Certifier.verify(peerKey, transcript, readFrame(in, SIGNED));

        KeyAgreement agreement = KeyAgreement.getInstance("X25519");
        agreement.init(ephemeral.getPrivate());
        agreement.doPhase(peerHello.publicKey(), true);
        byte[] sharedSecret = agreement.generateSecret();
        SecretKey i2rEncryption, i2rHmac, r2iEncryption, r2iHmac;
        try {
            int nonzero = 0;
            for (byte value : sharedSecret) nonzero |= value;
            Certifier.require(nonzero != 0, "Invalid all-zero X25519 shared secret");
            i2rEncryption = derive(sharedSecret, sessionId, "i2r-enc", "AES");
            i2rHmac = derive(sharedSecret, sessionId, "i2r-mac", "HmacSHA256");
            r2iEncryption = derive(sharedSecret, sessionId, "r2i-enc", "AES");
            r2iHmac = derive(sharedSecret, sessionId, "r2i-mac", "HmacSHA256");
        } finally {
            Arrays.fill(sharedSecret, (byte) 0);
        }
        Session session = new Session(sessionId, ownCertificate.subject(), expectedPeer, peerKey,
                peerCertificate.expiresAt(), initiator ? i2rEncryption : r2iEncryption,
                initiator ? i2rHmac : r2iHmac, initiator ? r2iEncryption : i2rEncryption,
                initiator ? r2iHmac : i2rHmac);
        Role localRole = initiator ? Role.INITIATOR : Role.RESPONDER;
        Role peerRole = initiator ? Role.RESPONDER : Role.INITIATOR;
        byte[] tag = mac(session.sendHmac(), confirmationBytes(sessionId, localRole));
        byte[] signature = Certifier.sign(identity.getPrivate(), confirmationSignatureBytes(sessionId, localRole, tag));
        writeFrame(out, CONFIRM, encode(writer -> {
            writeBytes(writer, tag);
            writeBytes(writer, signature);
        }));
        byte[] peerTag = verifyConfirmation(readFrame(in, CONFIRM), peerKey, sessionId, peerRole);
        Certifier.require(MessageDigest.isEqual(peerTag,
                mac(session.receiveHmac(), confirmationBytes(sessionId, peerRole))), "Key confirmation failed");

        writeFrame(out, READY, Certifier.sign(identity.getPrivate(), readyBytes(sessionId, localRole)));
        Certifier.verify(peerKey, readyBytes(sessionId, peerRole), readFrame(in, READY));
        return session;
    }

    static byte[] registrationBytes(byte[] challenge, byte[] certificate, String expectedPeer) throws IOException {
        return encode(out -> {
            writeString(out, "registration/v1");
            writeBytes(out, challenge);
            writeBytes(out, certificate);
            writeString(out, expectedPeer);
        });
    }

    /**
     * Encode complete handshake in initiator/responder order on both clients
     * @param nonce server's pairing nonce
     * @param initiatorCertificate initiator's identity record
     * @param initiator initiator's ephemeral key and challenge
     * @param responderCertificate responder's identity record
     * @param responder responder's ephemeral key and challenge
     * @return transcript bytes to sign
     */
    static byte[] transcript(byte[] nonce, byte[] initiatorCertificate, Hello initiator,
                             byte[] responderCertificate, Hello responder) throws IOException {
        return encode(out -> {
            writeString(out, "handshake/v1");
            out.writeInt(VERSION);
            writeBytes(out, nonce);
            writeString(out, Role.INITIATOR.name());
            writeBytes(out, initiatorCertificate);
            writeBytes(out, initiator.encode());
            writeString(out, Role.RESPONDER.name());
            writeBytes(out, responderCertificate);
            writeBytes(out, responder.encode());
        });
    }

    static byte[] confirmationBytes(byte[] sessionId, Role role) throws IOException {
        return encode(out -> {
            writeString(out, "key-confirmation/v1");
            writeBytes(out, sessionId);
            writeString(out, role.name());
        });
    }

    static byte[] confirmationSignatureBytes(byte[] sessionId, Role role, byte[] tag) throws IOException {
        return encode(out -> {
            writeString(out, "confirmation-signature/v1");
            writeBytes(out, confirmationBytes(sessionId, role));
            writeBytes(out, tag);
        });
    }

    /**
     * Verify signature on peer's confirmation tag
     * Caller still needs to check HMAC with incoming session key.
     * @param payload encoded tag and signature
     * @param peerKey certified peer public key
     * @param sessionId current session
     * @param peerRole expected peer role
     * @return signed HMAC tag
     */
    static byte[] verifyConfirmation(byte[] payload, PublicKey peerKey, byte[] sessionId, Role peerRole)
            throws IOException, GeneralSecurityException {
        try (DataInputStream in = reader(payload)) {
            byte[] tag = readBytes(in, 32);
            byte[] signature = readBytes(in, 384);
            requireEnd(in);
            Certifier.require(tag.length == 32, "Invalid confirmation tag length");
            Certifier.verify(peerKey, confirmationSignatureBytes(sessionId, peerRole, tag), signature);
            return tag;
        }
    }

    static byte[] readyBytes(byte[] sessionId, Role role) throws IOException {
        return encode(out -> {
            writeString(out, "session-ready/v1");
            writeBytes(out, sessionId);
            writeString(out, role.name());
        });
    }

    /**
     * Derive one directional key using HKDF-SHA256
     * @param secret X25519 shared secret
     * @param salt transcript hash used as salt and context
     * @param label key purpose, such as i2r-enc or r2i-mac
     * @param algorithm AES or HmacSHA256
     * @return 256-bit key
     */
    private static SecretKey derive(byte[] secret, byte[] salt, String label, String algorithm)
            throws IOException, GeneralSecurityException {
        byte[] info = encode(out -> {
            writeString(out, "session-key/v1");
            writeString(out, label);
            writeBytes(out, salt);
        });
        return KDF.getInstance("HKDF-SHA256").deriveKey(algorithm,
                HKDFParameterSpec.ofExtract().addIKM(secret).addSalt(salt).thenExpand(info, 32));
    }

    static byte[] mac(SecretKey key, byte[] data) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        return mac.doFinal(data);
    }

    static byte[] hash(byte[] data) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    record Hello(byte[] encodedPublicKey, byte[] challenge) {
        Hello {
            encodedPublicKey = encodedPublicKey.clone();
            challenge = challenge.clone();
        }
        @Override public byte[] encodedPublicKey() { return encodedPublicKey.clone(); }
        @Override public byte[] challenge() { return challenge.clone(); }
        byte[] encode() throws IOException {
            return Handshake.encode(out -> {
                writeBytes(out, encodedPublicKey);
                writeBytes(out, challenge);
            });
        }
        PublicKey publicKey() throws GeneralSecurityException {
            return KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(encodedPublicKey));
        }
        static Hello decode(byte[] bytes) throws IOException, GeneralSecurityException {
            try (DataInputStream in = reader(bytes)) {
                Hello hello = new Hello(readBytes(in, 128), readBytes(in, 32));
                requireEnd(in);
                Certifier.require(hello.challenge.length == 32, "Invalid handshake challenge");
                hello.publicKey();
                return hello;
            }
        }
    }

    @FunctionalInterface
    interface Writer { void write(DataOutputStream out) throws IOException; }

    static byte[] encode(Writer writer) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) { writer.write(out); }
        if (buffer.size() > MAX_FRAME_SIZE) throw new IOException("Encoded data exceeds size limit");
        return buffer.toByteArray();
    }

    static DataInputStream reader(byte[] bytes) {
        return new DataInputStream(new ByteArrayInputStream(bytes));
    }

    static void writeBytes(DataOutputStream out, byte[] bytes) throws IOException {
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    /**
     * Read length-prefixed field from an in-memory frame
     * @param in stream over bytes already read from socket
     * @param maximum largest allowed field size
     * @return field bytes
     */
    static byte[] readBytes(DataInputStream in, int maximum) throws IOException {
        int length = in.readInt();
        // available() is remaining bytes in this in-memory frame
        if (length < 0 || length > maximum || length > in.available()) {
            throw new IOException("Invalid binary field length");
        }
        byte[] bytes = new byte[length];
        in.readFully(bytes);
        return bytes;
    }

    static void writeString(DataOutputStream out, String text) throws IOException {
        writeBytes(out, text.getBytes(StandardCharsets.UTF_8));
    }

    static String readName(DataInputStream in) throws IOException {
        String name = decodeUtf8(readBytes(in, 32));
        if (!Certifier.validName(name)) throw new IOException("Invalid username");
        return name;
    }

    static String decodeUtf8(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
    }

    static void requireEnd(DataInputStream in) throws IOException {
        if (in.available() != 0) throw new IOException("Trailing encoded data");
    }

    static void writeFrame(DataOutputStream out, int type, byte[] payload) throws IOException {
        if (payload.length > MAX_FRAME_SIZE - 8) throw new IOException("Frame too large");
        synchronized (out) {
            out.writeInt(payload.length + 8);
            out.writeInt(VERSION);
            out.writeInt(type);
            out.write(payload);
            out.flush();
        }
    }

    /**
     * Read one frame and check length, version, and message type
     * @param in connection input
     * @param expectedType type allowed at this stage
     * @return payload without frame header
     */
    static byte[] readFrame(DataInputStream in, int expectedType) throws IOException {
        int length = in.readInt();
        if (length < 8 || length > MAX_FRAME_SIZE) throw new IOException("Invalid frame length");
        byte[] frame = new byte[length];
        in.readFully(frame);
        try (DataInputStream data = reader(frame)) {
            if (data.readInt() != VERSION || data.readInt() != expectedType) {
                throw new IOException("Unsupported version or unexpected message type");
            }
            return data.readNBytes(length - 8);
        }
    }
}
