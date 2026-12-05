# Secure Terminal Chat

End-to-end encrypted messaging between two terminal clients, written in Java using
primarily the `javax.crypto`, `java.io`, `java.net`, and `java.security` packages.

Alice and Bob connect to the same relay server. A handshake verifies their identities
and establishes shared session keys using X25519 and HKDF-SHA256. When Bob sends a
message, his client encrypts it using AES CTR mode with no padding, attaches an
HMAC-SHA256 tag, and signs the message fields and tag with his identity private key.
The server verifies Bob's signature and sequence number before forwarding the packet
to Alice. Alice checks the signature and HMAC, rejects replays, then decrypts and
displays the text. Sending from Alice to Bob follows the same process.

The certifier signs approved username/public-key bindings before either client joins
a conversation. It does not sign individual messages. The server has the certifier's
trusted public key, but no conversation encryption/HMAC keys or certifier private key.

## Important Methods

| Method | What it does |
| --- | --- |
| `Client.generateIdentity()` | Creates RSA identity keys and a signed request for certifier approval. |
| `Client.connect()` | Connects to the relay and proves possession of the client's private key. |
| `Client.startSession()` | Runs the handshake and stores the confirmed session keys. |
| `Client.sendMessage()` | Encrypts, tags, signs, and sends a message. |
| `Client.receiveLoop()` | Reads incoming packets and displays accepted messages. |
| `Client.processMessage()` | Checks signature, HMAC, and session/sequence information before decrypting. |
| `Server.start()` | Accepts two clients and starts the conversation. |
| `Server.authenticateClient()` | Checks the identity record and a signature over a fresh server challenge. |
| `Server.relayHandshake()` | Exchanges handshake data and verifies the clients' signatures. |
| `Server.relay()` | Verifies each message's signature and sequence before forwarding it. |
| `Certifier.issueCertificate()` | Signs an approved username/public-key binding. |
| `Certifier.verifyCertificate()` | Checks the subject, validity period, issuer signature, and public key. |
| `Handshake.establishSession()` | Authenticates the peer, derives directional keys, and confirms key agreement. |
| `Handshake.transcript()` | Encodes the handshake data in the same order for both clients to sign. |
| `Handshake.readFrame()` / `writeFrame()` | Reads or writes a bounded, length-prefixed binary packet. |

## Use

### Requirements

Note: the following is for running the application from the terminal. However, I highly recommend using Eclipse to simplify this process (notes at the end).

- JDK 25
- Maven
- No external application libraries

Run commands from the project root. Make sure `java -version` and `mvn -version` both
report Java 25. On macOS, select it with:

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 25)
```

### Compile

```bash
mvn compile
```

### Identity Setup

Do this once for a fresh checkout. If `.local` already contains the demo identities,
skip to running the application. Setup does not overwrite existing files.

```bash
mkdir -p .local
java -cp target/classes chat.Certifier init .local/issuer
java -cp target/classes chat.Client keygen alice .local/alice
java -cp target/classes chat.Client keygen bob .local/bob
```

The certifier operator approves each username/key binding separately. A request's
signature proves private-key possession, not username ownership. After approval:

```bash
java -cp target/classes chat.Certifier issue .local/issuer alice .local/alice/request.bin .local/alice/identity.cert --approve
java -cp target/classes chat.Certifier issue .local/issuer bob .local/bob/request.bin .local/bob/identity.cert --approve
mkdir -p .local/trust
cp .local/issuer/issuer-public.der .local/trust/issuer-public.der
```

### Running the Application

Start the server:

```bash
java -cp target/classes chat.Server .local/trust/issuer-public.der
```

In another terminal, start Alice:

```bash
java -cp target/classes chat.Client alice .local/alice bob .local/trust/issuer-public.der
```

In a third terminal, start Bob:

```bash
java -cp target/classes chat.Client bob .local/bob alice .local/trust/issuer-public.der
```

Start both clients within two minutes and wait for `Secure session ready`. Both
connect to `127.0.0.1:5000` by default. Type a message and press Enter; the other
client displays it with the sender's name, for example `bob: hello alice`.

Type `OVER` or `/quit` to disconnect. The server handles one conversation per run,
so restart the server and both clients to start another. Messages are limited to
64 KiB of UTF-8 text. Identity records expire after 30 days.

### Eclipse

Import the project using **File > Import > Maven > Existing Maven Projects** and
select JDK 25. Then open **Run > Run Configurations > Java Application** and run:

1. **Chat Server**
2. **Chat Alice**
3. **Chat Bob**

The included `.launch` files contain the arguments and project working directory.
Run identity setup first if the files do not exist. Use **Display Selected Console**
in the Console view to switch between clients before typing.

## Credits

Socket programming reference: [GeeksforGeeks](https://www.geeksforgeeks.org/java/socket-programming-in-java/).