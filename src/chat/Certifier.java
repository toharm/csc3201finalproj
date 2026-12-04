package chat;

import java.io.DataInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Set;

public final class Certifier {
    public static final int RSA_BITS = 3072;
    
    private final KeyPair signingKeyPair;

    public Certifier(KeyPair signingKeyPair) {
        this.signingKeyPair = signingKeyPair;
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        if (args.length == 2 && args[0].equals("init")) {
            Path directory = Path.of(args[1]);
            Files.createDirectory(directory);
            KeyPair pair = generateKeyPair();
            writeNew(directory.resolve("issuer-private.pk8"), pair.getPrivate().getEncoded(), true);
            writeNew(directory.resolve("issuer-public.der"), pair.getPublic().getEncoded(), false);
            System.out.println("Created certifier. Distribute issuer-public.der separately.");
        } else if (args.length == 6 && args[0].equals("issue") && args[5].equals("--approve")) {
            Path directory = Path.of(args[1]);
            String approvedSubject = args[2];
            try (DataInputStream in = Handshake.reader(readLimited(Path.of(args[3]), 8192))) {
                String subject = Handshake.readName(in);
                byte[] publicBytes = Handshake.readBytes(in, 1024);
                byte[] proof = Handshake.readBytes(in, 384);
                Handshake.requireEnd(in);
                require(subject.equals(approvedSubject), "Approval subject does not match request");
                PublicKey publicKey = decodePublicKey(publicBytes);
                /* Request signature proves key possession, not username ownership */
                verify(publicKey, enrollmentBytes(subject, publicBytes), proof);
                KeyPair issuer = new KeyPair(readPublicKey(directory.resolve("issuer-public.der")),
                        readPrivateKey(directory.resolve("issuer-private.pk8")));
                Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
                IdentityCertificate certificate = new Certifier(issuer).issueCertificate(
                        approvedSubject, publicKey, now, now.plus(30, ChronoUnit.DAYS));
                verifyCertificate(certificate, issuer.getPublic(), subject, now);
                writeNew(Path.of(args[4]), certificate.encode(), false);
                System.out.println("Issued identity record for " + subject);
            }
        } else {
            System.out.println("Certifier init <new-directory>\n"
                    + "Certifier issue <issuer-directory> <approved-username> <request-file> <certificate-out> --approve");
        }
    }
    
    /**
     * generate the public/private key with RSA
     * @return the KeyPair
     * @throws GeneralSecurityException
     */
    public static KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_BITS, new SecureRandom());
        return generator.generateKeyPair();
    }

    /**
     * Sign an approved username/public-key binding
     * Caller must check approval and request signature first.
     * @param approvedSubject approved username
     * @param identityKey user's public key
     * @param issuedAt start of validity
     * @param expiresAt end of validity
     * @return signed identity record
     */
    public IdentityCertificate issueCertificate(String approvedSubject, PublicKey identityKey,
                                                 Instant issuedAt, Instant expiresAt)
            throws IOException, GeneralSecurityException {
        require(validName(approvedSubject), "Invalid username");
        validatePublicKey(identityKey);
        issuedAt = issuedAt.truncatedTo(ChronoUnit.SECONDS);
        expiresAt = expiresAt.truncatedTo(ChronoUnit.SECONDS);
        require(issuedAt.isBefore(expiresAt), "Invalid validity interval");
        byte[] publicBytes = identityKey.getEncoded();
        byte[] signature = sign(signingKeyPair.getPrivate(),
                certificateBytes(approvedSubject, publicBytes, issuedAt, expiresAt));
        return new IdentityCertificate(approvedSubject, publicBytes, issuedAt, expiresAt, signature);
    }

    /**
     * Check certificate subject, validity, issuer signature, and RSA key
     * @param certificate identity record to check
     * @param trustedIssuer issuer public key received during setup
     * @param expectedSubject expected username
     * @param now time used for validity check
     * @return verified user public key
     */
    public static PublicKey verifyCertificate(IdentityCertificate certificate, PublicKey trustedIssuer,
                                              String expectedSubject, Instant now)
            throws IOException, GeneralSecurityException {
        require(validName(certificate.subject()) && certificate.subject().equals(expectedSubject),
                "Unexpected certificate subject");
        require(certificate.issuedAt().isBefore(certificate.expiresAt())
                && !now.isBefore(certificate.issuedAt()) && now.isBefore(certificate.expiresAt()),
                "Identity record is expired or not yet valid");
        validatePublicKey(trustedIssuer);
        verify(trustedIssuer, certificateBytes(certificate.subject(), certificate.encodedPublicKey(),
                certificate.issuedAt(), certificate.expiresAt()), certificate.issuerSignature());
        return decodePublicKey(certificate.encodedPublicKey());
    }

    public record IdentityCertificate(String subject, byte[] encodedPublicKey, Instant issuedAt,
                                      Instant expiresAt, byte[] issuerSignature) {
        public IdentityCertificate {
            issuedAt = issuedAt.truncatedTo(ChronoUnit.SECONDS);
            expiresAt = expiresAt.truncatedTo(ChronoUnit.SECONDS);
            encodedPublicKey = encodedPublicKey.clone();
            issuerSignature = issuerSignature.clone();
        }
        @Override public byte[] encodedPublicKey() { return encodedPublicKey.clone(); }
        @Override public byte[] issuerSignature() { return issuerSignature.clone(); }

        public byte[] encode() throws IOException {
            return Handshake.encode(out -> {
                Handshake.writeString(out, subject);
                Handshake.writeBytes(out, encodedPublicKey);
                out.writeLong(issuedAt.getEpochSecond());
                out.writeLong(expiresAt.getEpochSecond());
                Handshake.writeBytes(out, issuerSignature);
            });
        }

        public static IdentityCertificate decode(byte[] encoded) throws IOException {
            try (DataInputStream in = Handshake.reader(encoded)) {
                String subject = Handshake.readName(in);
                byte[] key = Handshake.readBytes(in, 1024);
                long issued = in.readLong();
                long expires = in.readLong();
                byte[] signature = Handshake.readBytes(in, 384);
                Handshake.requireEnd(in);
                try {
                    return new IdentityCertificate(subject, key, Instant.ofEpochSecond(issued),
                            Instant.ofEpochSecond(expires), signature);
                } catch (java.time.DateTimeException e) {
                    throw new IOException("Invalid certificate timestamp", e);
                }
            }
        }
    }

    private static byte[] certificateBytes(String subject, byte[] key, Instant issued, Instant expires)
            throws IOException {
        return Handshake.encode(out -> {
            Handshake.writeString(out, "identity-record/v1");
            Handshake.writeString(out, subject);
            Handshake.writeBytes(out, key);
            out.writeLong(issued.getEpochSecond());
            out.writeLong(expires.getEpochSecond());
        });
    }

    static byte[] enrollmentBytes(String subject, byte[] publicKey) throws IOException {
        return Handshake.encode(out -> {
            Handshake.writeString(out, "enrollment-proof/v1");
            Handshake.writeString(out, subject);
            Handshake.writeBytes(out, publicKey);
        });
    }

    public static byte[] sign(PrivateKey key, byte[] bytes) throws GeneralSecurityException {
        Signature signature = signature();
        signature.initSign(key, new SecureRandom());
        signature.update(bytes);
        return signature.sign();
    }

    public static void verify(PublicKey key, byte[] bytes, byte[] signed) throws GeneralSecurityException {
        require(signed.length == 384, "Invalid RSA-3072 signature length");
        Signature signature = signature();
        signature.initVerify(key);
        signature.update(bytes);
        require(signature.verify(signed), "Signature verification failed");
    }

    private static Signature signature() throws GeneralSecurityException {
        Signature signature = Signature.getInstance("RSASSA-PSS");
        signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        return signature;
    }

    static void validatePublicKey(PublicKey key) throws GeneralSecurityException {
        require(key instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() == RSA_BITS
                && rsa.getPublicExponent().signum() > 0 && rsa.getPublicExponent().testBit(0)
                && rsa.getPublicExponent().bitLength() >= 17, "Expected an RSA-3072 public key");
    }

    public static PublicKey decodePublicKey(byte[] encoded) throws GeneralSecurityException {
        PublicKey key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encoded));
        validatePublicKey(key);
        return key;
    }

    public static PublicKey readPublicKey(Path path) throws IOException, GeneralSecurityException {
        return decodePublicKey(readLimited(path, 1024));
    }

    public static PrivateKey readPrivateKey(Path path) throws IOException, GeneralSecurityException {
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(readLimited(path, 8192)));
    }

    static byte[] readLimited(Path path, int maximum) throws IOException {
        try (var in = Files.newInputStream(path)) {
            byte[] bytes = in.readNBytes(maximum + 1);
            if (bytes.length > maximum) throw new IOException("File exceeds size limit: " + path);
            return bytes;
        }
    }

    /**
     * Create file without replacing an existing one
     * Private files get owner-only permissions where POSIX permissions are supported.
     * @param path new file
     * @param bytes data to write
     * @param secret whether file contains a private key
     */
    static void writeNew(Path path, byte[] bytes, boolean secret) throws IOException {
        FileAttribute<?>[] attributes = secret && Files.getFileStore(path.toAbsolutePath().getParent())
                .supportsFileAttributeView("posix")
                ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rw-------"))} : new FileAttribute<?>[0];
        try (SeekableByteChannel channel = Files.newByteChannel(path,
                Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), attributes)) {
            ByteBuffer buffer = ByteBuffer.wrap(bytes);
            while (buffer.hasRemaining()) channel.write(buffer);
        }
    }

    static boolean validName(String name) {
        return name != null && name.matches("[A-Za-z0-9_-]{1,32}");
    }

    static void require(boolean condition, String message) throws GeneralSecurityException {
        if (!condition) throw new GeneralSecurityException(message);
    }
}
