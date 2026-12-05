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

### Attacker Demo

`Attacker` is a local proxy between Alice and the relay. The proxy reads no identity private keys or conversation keys.

For an interactive demo in Eclipse, start a fresh set of processes in this order:

1. **Chat Server**
2. **Chat Attacker**
3. **Chat Alice via Attacker** (instead of **Chat Alice**)
4. **Chat Bob**

In the attacker console, enter a command and press Enter. Then send a message from
Alice's console. The selected attack applies to her next chat packet only.

| Command | Action |
| --- | --- |
| `normal` | Forward packets unchanged. This is the initial/default behavior. |
| `tamper` | Change a ciphertext byte while keeping the original signature. |
| `replay` | Forward the same signed packet twice, with the same sequence number. |
| `spoof` | Change the claimed sender to Bob while keeping Alice's original signature. |
| `quit` | Close the proxy and end the conversation. |

An empty message has no ciphertext bytes, so `tamper` changes its HMAC tag instead.
The relay should reject the modified signature or duplicate sequence. In the
case of rejection, both clients' connections are closed, which should be apparent
within the respective consoles. 

Terminal equivalent (Alice still needs to use port 5001):

```bash
java -cp target/classes chat.Attacker proxy
java -cp target/classes chat.Client alice .local/alice bob .local/trust/issuer-public.der 127.0.0.1 5001
```

Run the two commands in separate terminals after starting the server, then start
Bob normally. To arm an attack at startup, use `Attacker proxy replay`,
`Attacker proxy tamper`, or `Attacker proxy spoof`.

### Direct Connection Attempt

For a direct impersonation attempt, run **Chat Server**, then **Chat Impersonation**.
This opens a new connection to port 5000, presents Alice's public identity record,
and signs the server challenge with an unrelated attacker key. It never reads
Alice's private key. Check the server console for `Signature verification failed`.
A connection closure alone is not proof of that specific rejection reason.

```bash
java -cp target/classes chat.Attacker probe
```

Use a fresh server for this test. After two legitimate clients pair, the relay
closes its listening socket; a third connection is refused before authentication.
A refusal does not demonstrate rejection of a forged signature or a replay.

### Repeatable Scenarios

Run **Chat Scenarios** in Eclipse, or:

```bash
java -cp target/classes chat.Attacker suite
```

This starts its own servers and real client processes on OS-assigned loopback
ports. It can run separately from a manually started conversation. Existing demo
identities must already be set up.

| Scenario | Evidence checked |
| --- | --- |
| Normal Chat | Both clients display the other's text and relay verifies both messages. |
| Wrong Peer Pairing | Alice expects mallory, Bob expects alice; server blocks pairing before chat. |
| Invalid Signature | Proxy changes Alice's ciphertext; relay rejects it and Bob receives no message. |
| Duplicate Sequence | Bob receives the original once; relay rejects the identical replay. |
| Forged Sender | Proxy claims the packet came from Bob; relay rejects the signature. |
| Forged Login | New connection presents Alice's public record with an attacker-signed proof; server rejects it. |

Wrong Peer Pairing is a separate configuration test using legitimate clients;
it does not pretend an outsider can alter a signed registration.

Each run saves `results.csv` and all server/client logs in a new directory under
`.local/attacker-results`. Outcomes come from actual logs and delivery counts.
A timeout, unexpected rejection reason, or incorrect delivery count is a `FAIL`;
the runner exits with an error if any case fails. Keep these files with your
recorded evaluation results rather than assuming the expected outcomes occurred.

## Credits

Socket programming reference: [GeeksforGeeks](https://www.geeksforgeeks.org/java/socket-programming-in-java/).