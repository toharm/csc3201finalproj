package chat;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public final class Attacker {
    private static final String ADDRESS = "127.0.0.1";
    private static final int PROXY_PORT = 5001;
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final Path TRUST = Path.of(".local/trust/issuer-public.der");

    private enum Action { NORMAL, TAMPER, REPLAY, SPOOF }

    public static void main(String[] args) throws Exception {
        String mode = args.length == 0 ? "proxy" : args[0];
        if (mode.equals("suite") && args.length <= 2) {
            Path output = args.length == 2 ? Path.of(args[1]) : Path.of(".local/attacker-results");
            runScenarios(output);
        } else if (mode.equals("probe") && args.length <= 2) {
            int relayPort = args.length > 1 ? port(args[1]) : Server.LISTENING_PORT;
            System.out.println(attemptLogin(relayPort));
            System.out.println("Check Server console for the signature rejection reason.");
        } else if (mode.equals("proxy") && args.length <= 4) {
            Action action = args.length > 1 ? Action.valueOf(args[1].toUpperCase(Locale.ROOT)) : Action.NORMAL;
            int proxyPort = args.length > 2 ? port(args[2]) : PROXY_PORT;
            int relayPort = args.length > 3 ? port(args[3]) : Server.LISTENING_PORT;
            try (Proxy proxy = new Proxy(proxyPort, relayPort, action)) {
                System.out.println("Alice connects to " + ADDRESS + ":" + proxy.port());
                System.out.println("Commands: normal, tamper, replay, spoof, quit");
                System.out.println("An attack changes the next Alice-to-server chat packet only.");
                Thread.startVirtualThread(() -> readCommands(proxy));
                proxy.run();
                if (proxy.failure != null) throw proxy.failure;
            }
        } else {
            System.out.println("Attacker proxy [normal|tamper|replay|spoof] [proxy-port=5001] [relay-port=5000]\n"
                    + "Attacker probe [relay-port=5000]\n"
                    + "Attacker suite [results-directory]");
        }
    }

    private static int port(String value) {
        int port = Integer.parseInt(value);
        if (port < 1 || port > 65535) throw new IllegalArgumentException("Port must be 1-65535");
        return port;
    }

    /**
     * Try registering as Alice using her public record but an unrelated private key
     * @param relayPort port of a fresh relay server
     * @return observed connection response
     */
    private static String attemptLogin(int relayPort) throws IOException, GeneralSecurityException {
        byte[] certificate = Certifier.readLimited(Path.of(".local/alice/identity.cert"), 8192);
        KeyPair attackerKey = Certifier.generateKeyPair();
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(ADDRESS, relayPort), 5000);
            socket.setSoTimeout(5000);
            DataInputStream in = new DataInputStream(socket.getInputStream());
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            byte[] challenge = Handshake.readFrame(in, Handshake.CHALLENGE);
            byte[] proof = Certifier.sign(attackerKey.getPrivate(),
                    Handshake.registrationBytes(challenge, certificate, "bob"));
            Handshake.writeFrame(out, Handshake.AUTH, Handshake.encode(writer -> {
                Handshake.writeBytes(writer, certificate);
                Handshake.writeString(writer, "bob");
                Handshake.writeBytes(writer, proof);
            }));
            try {
                if (in.read() == -1) return "Relay closed connection after forged Alice registration";
            } catch (SocketException e) {
                return "Relay reset connection after forged Alice registration";
            }
            throw new IOException("Relay sent an unexpected response to forged registration");
        }
    }

    private static void readCommands(Proxy proxy) {
        BufferedReader terminal = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        try {
            String line;
            while ((line = terminal.readLine()) != null) {
                if (line.strip().equalsIgnoreCase("quit")) {
                    proxy.close();
                    return;
                }
                try {
                    Action action = Action.valueOf(line.strip().toUpperCase(Locale.ROOT));
                    proxy.nextAction.set(action);
                    System.out.println("Next chat packet: " + action);
                } catch (IllegalArgumentException e) {
                    System.out.println("Use normal, tamper, replay, spoof, or quit.");
                }
            }
        } catch (IOException e) {
            System.err.println("Attacker input ended: " + e.getMessage());
            proxy.close();
        }
    }

    /**
     * Forward one client connection through a local proxy
     * Handshake passes unchanged; only chat packets can be modified.
     */
    private static final class Proxy implements Runnable, AutoCloseable {
        private final ServerSocket listener;
        private final int relayPort;
        private final AtomicReference<Action> nextAction;
        private volatile Socket client;
        private volatile Socket relay;
        private volatile boolean closed;
        private volatile IOException failure;

        private Proxy(int proxyPort, int relayPort, Action action) throws IOException {
            this.relayPort = relayPort;
            nextAction = new AtomicReference<>(action);
            listener = new ServerSocket();
            listener.bind(new InetSocketAddress(ADDRESS, proxyPort), 1);
        }

        private int port() { return listener.getLocalPort(); }

        @Override public void run() {
            try {
                client = listener.accept();
                listener.close();
                if (closed) return;
                relay = new Socket();
                relay.connect(new InetSocketAddress(ADDRESS, relayPort), 5000);
                if (closed) return;
                System.out.println("Proxy connected to relay on " + relayPort);
                Thread outgoing = Thread.startVirtualThread(() -> forward(client, relay, true));
                Thread incoming = Thread.startVirtualThread(() -> forward(relay, client, false));
                outgoing.join();
                incoming.join();
            } catch (IOException e) {
                if (!closed) failure = e;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                failure = new IOException("Proxy interrupted", e);
            } finally {
                close();
            }
        }

        private void forward(Socket source, Socket destination, boolean outgoing) {
            try {
                DataInputStream in = new DataInputStream(source.getInputStream());
                DataOutputStream out = new DataOutputStream(destination.getOutputStream());
                while (!closed) {
                    Frame frame = readFrame(in);
                    if (outgoing && frame.type == Handshake.CHAT) {
                        changeMessage(out, frame, nextAction.getAndSet(Action.NORMAL));
                    } else {
                        Handshake.writeFrame(out, frame.type, frame.payload);
                    }
                }
            } catch (EOFException e) {
                // other endpoint ended the conversation
            } catch (SocketException e) {
                if (!closed) failure = e;
            } catch (IOException e) {
                if (!closed) failure = e;
            } finally {
                close();
            }
        }

        @Override public void close() {
            closed = true;
            try { listener.close(); } catch (IOException ignored) { /* ignore */ }
            closeSocket(client);
            closeSocket(relay);
        }
    }

    /**
     * Change signed data or repeat an already signed packet, without using any keys
     * @param out connection to relay
     * @param frame original client packet
     * @param action attack selected for this packet
     */
    private static void changeMessage(DataOutputStream out, Frame frame, Action action) throws IOException {
        Client.ChatMessage message = Client.ChatMessage.decode(frame.payload);
        byte[] payload = frame.payload;
        if (action == Action.TAMPER || action == Action.SPOOF) {
            byte[] ciphertext = message.ciphertext();
            byte[] tag = message.authenticationTag();
            String sender = message.senderId();
            if (action == Action.TAMPER) {
                if (ciphertext.length > 0) ciphertext[0] ^= 1;
                else tag[0] ^= 1;
            } else {
                sender = message.recipientId();
            }
            // keep original signature so the relay sees a forged packet
            payload = new Client.ChatMessage(message.protocolVersion(), message.sessionId(), sender,
                    message.recipientId(), message.sequenceNumber(), message.iv(), ciphertext, tag,
                    message.senderSignature()).encode();
        }
        Handshake.writeFrame(out, Handshake.CHAT, payload);
        if (action == Action.REPLAY) Handshake.writeFrame(out, Handshake.CHAT, payload);
        System.out.println(action + " on " + message.senderId() + " sequence " + message.sequenceNumber());
    }

    private record Frame(int type, byte[] payload) { }

    private static Frame readFrame(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length < 8 || length > Handshake.MAX_FRAME_SIZE) throw new IOException("Invalid frame length");
        int version = in.readInt();
        int type = in.readInt();
        if (version != Handshake.VERSION) throw new IOException("Unexpected protocol version");
        byte[] payload = new byte[length - 8];
        in.readFully(payload);
        return new Frame(type, payload);
    }

    /**
     * Run each scenario with a fresh server and real client processes
     * @param output directory for CSV results and process logs
     */
    private static void runScenarios(Path output) throws Exception {
        for (Path file : List.of(TRUST, Path.of(".local/alice/identity.cert"), Path.of(".local/bob/identity.cert"))) {
            if (!Files.isRegularFile(file)) throw new IOException("Run identity setup first; missing " + file);
        }
        Runtime.getRuntime().addShutdownHook(new Thread(() ->
                ProcessHandle.current().descendants().forEach(child -> child.destroy())));
        Files.createDirectories(output);
        Path results = Files.createTempDirectory(output, "run-");
        StringBuilder csv = new StringBuilder("Scenario,Expected,Observed,Outcome\n");
        int failures = 0;
        System.out.printf("%-22s %-10s %s%n", "Scenario", "Outcome", "Observed behavior");
        for (String scenario : List.of("Normal Chat", "Wrong Peer Pairing", "Invalid Signature", "Duplicate Sequence", "Forged Sender", "Forged Login")) {
            Result result = runScenario(scenario, results);
            if (!result.passed) failures++;
            System.out.printf("%-22s %-10s %s%n", scenario, result.outcome, result.observed);
            csv.append(csv(scenario)).append(',').append(csv(result.expected)).append(',')
                    .append(csv(result.observed)).append(',').append(csv(result.outcome)).append('\n');
            // save completed cases even if a later scenario fails
            Files.writeString(results.resolve("results.csv"), csv, StandardCharsets.UTF_8);
        }
        System.out.println("Results: " + results.toAbsolutePath().normalize());
        if (failures > 0) throw new IllegalStateException(failures + " scenario(s) failed; check the logs");
    }

    private record Result(boolean passed, String expected, String observed, String outcome) { }

    private static Result runScenario(String scenario, Path output) throws Exception {
        boolean wrongPeer = scenario.equals("Wrong Peer Pairing");
        Action action = switch (scenario) {
            case "Invalid Signature" -> Action.TAMPER;
            case "Duplicate Sequence" -> Action.REPLAY;
            case "Forged Sender" -> Action.SPOOF;
            default -> Action.NORMAL;
        };
        String expected = switch (scenario) {
            case "Normal Chat" -> "Both clients decrypt and display the other's message";
            case "Wrong Peer Pairing" -> "Server blocks mismatched expected peers before chat";
            case "Forged Login" -> "Server rejects Alice certificate with proof signed by attacker key";
            case "Invalid Signature", "Forged Sender" -> "Relay rejects forged packet before forwarding";
            default -> "Relay accepts original packet once and rejects its replay";
        };
        List<Child> children = new ArrayList<>();
        Proxy proxy = null;
        Thread proxyThread = null;
        try {
            Child server = Child.start("server", "chat.Server", TRUST.toString(), "0");
            children.add(server);
            String listening = server.awaitLine("Listening on " + ADDRESS + ":");
            int relayPort = Integer.parseInt(listening.substring(listening.lastIndexOf(':') + 1));
            if (scenario.equals("Forged Login")) {
                String response = attemptLogin(relayPort);
                server.awaitExit();
                boolean rejected = server.contains("Signature verification failed")
                        && !server.contains("Authenticated alice");
                String observed = rejected ? "Server rejected proof signed with attacker's key"
                        : response + "; expected signature rejection missing from server log";
                return new Result(rejected, expected, observed, rejected ? "BLOCKED" : "FAIL");
            }
            int alicePort = relayPort;
            if (!wrongPeer) {
                proxy = new Proxy(0, relayPort, action);
                alicePort = proxy.port();
                proxyThread = Thread.startVirtualThread(proxy);
            }
            Child alice = Child.start("alice", "chat.Client", "alice", ".local/alice", wrongPeer ? "mallory" : "bob",
                    TRUST.toString(), ADDRESS, Integer.toString(alicePort));
            children.add(alice);
            server.awaitLine("Authenticated alice");
            Child bob = Child.start("bob", "chat.Client", "bob", ".local/bob", "alice", TRUST.toString(),
                    ADDRESS, Integer.toString(relayPort));
            children.add(bob);

            if (wrongPeer) {
                for (Child child : children) child.awaitExit();
                boolean blocked = server.contains("Clients do not expect each other")
                        && !alice.contains("Secure session ready") && !bob.contains("Secure session ready");
                String observed = blocked ? "Server rejected mismatched expected peers before chat"
                        : "Pairing rejection=" + server.contains("Clients do not expect each other")
                        + "; Alice ready=" + alice.contains("Secure session ready")
                        + "; Bob ready=" + bob.contains("Secure session ready");
                return new Result(blocked, expected, observed, blocked ? "BLOCKED" : "FAIL");
            }
            alice.awaitLine("Secure session ready");
            bob.awaitLine("Secure session ready");
            alice.send("hello bob");
            if (action == Action.NORMAL) {
                bob.awaitLine("alice: hello bob");
                bob.send("hello alice");
                alice.awaitLine("bob: hello alice");
                alice.send("OVER");
            }
            for (Child child : children) child.awaitExit();
            if (proxyThread != null) proxyThread.join(TIMEOUT.toMillis());
            long delivered = bob.count("alice: hello bob");
            if (action == Action.NORMAL) {
                boolean passed = delivered == 1 && alice.count("bob: hello alice") == 1
                        && server.contains("Verified alice message 0") && server.contains("Verified bob message 0")
                        && children.stream().allMatch(child -> child.process.exitValue() == 0);
                String observed = passed ? "Both clients displayed plaintext; relay verified both messages"
                        : "Bob deliveries=" + delivered + "; Alice deliveries=" + alice.count("bob: hello alice")
                        + "; relay verified Alice=" + server.contains("Verified alice message 0")
                        + "; relay verified Bob=" + server.contains("Verified bob message 0");
                return new Result(passed, expected, observed, passed ? "PASS" : "FAIL");
            }
            String rejection = action == Action.REPLAY ? "Replay or unexpected sequence number" : "Signature verification failed";
            long verified = server.count("Verified alice message 0");
            boolean rejected = server.contains("Rejected message: " + rejection)
                    && delivered == (action == Action.REPLAY ? 1 : 0)
                    && verified == (action == Action.REPLAY ? 1 : 0);
            String observed = action == Action.REPLAY
                    ? "Relay rejected duplicate sequence; Bob received original exactly once"
                    : "Relay rejected signature; Bob received no message";
            if (!rejected) observed = "Expected relay rejection=" + server.contains("Rejected message: " + rejection)
                    + "; Bob deliveries=" + delivered + "; relay acceptances=" + verified;
            return new Result(rejected, expected, observed, rejected ? "REJECTED" : "FAIL");
        } catch (IOException | GeneralSecurityException | InterruptedException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return new Result(false, expected, String.valueOf(e.getMessage()), "FAIL");
        } finally {
            if (proxy != null) proxy.close();
            for (Child child : children) child.close();
            if (proxyThread != null) proxyThread.join(2000);
            String prefix = scenario.toLowerCase(Locale.ROOT).replace(' ', '-');
            for (Child child : children) {
                Files.writeString(output.resolve(prefix + "-" + child.name + ".log"), child.log(), StandardCharsets.UTF_8);
            }
        }
    }

    private static String csv(String value) {
        return '"' + value.replace("\"", "\"\"") + '"';
    }

    private static void closeSocket(Socket socket) {
        if (socket != null) {
            try { socket.close(); } catch (IOException ignored) { /* ignore */ }
        }
    }

    private static final class Child implements AutoCloseable {
        private static final String END = "\u0000END";
        private final String name;
        private final Process process;
        private final Thread reader;
        private final List<String> lines = new ArrayList<>();
        private final BlockingQueue<String> pending = new LinkedBlockingQueue<>();

        private Child(String name, Process process) {
            this.name = name;
            this.process = process;
            reader = Thread.startVirtualThread(() -> {
                try (BufferedReader in = process.inputReader(StandardCharsets.UTF_8)) {
                    String line;
                    while ((line = in.readLine()) != null) {
                        synchronized (lines) { lines.add(line); }
                        pending.add(line);
                    }
                } catch (IOException e) {
                    synchronized (lines) { lines.add("Output error: " + e.getMessage()); }
                } finally {
                    pending.add(END);
                }
            });
        }

        private static Child start(String name, String mainClass, String... args) throws IOException {
            List<String> command = new ArrayList<>(List.of(
                    Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                    "-cp", System.getProperty("java.class.path"), mainClass));
            command.addAll(List.of(args));
            return new Child(name, new ProcessBuilder(command).redirectErrorStream(true).start());
        }

        private String awaitLine(String text) throws IOException, InterruptedException {
            long deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (System.nanoTime() < deadline) {
                String line = pending.poll(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                if (line == null || line.equals(END)) break;
                if (line.contains(text)) return line;
            }
            throw new IOException(name + " did not report: " + text + "; check its log");
        }

        private void send(String message) throws IOException {
            OutputStreamWriter out = new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8);
            out.write(message + "\n");
            out.flush();
        }

        private void awaitExit() throws IOException, InterruptedException {
            if (!process.waitFor(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)) {
                throw new IOException(name + " did not exit before timeout");
            }
            reader.join(TIMEOUT.toMillis());
        }

        private boolean contains(String text) {
            synchronized (lines) { return lines.stream().anyMatch(line -> line.contains(text)); }
        }

        private long count(String text) {
            synchronized (lines) { return lines.stream().filter(line -> line.equals(text)).count(); }
        }

        private String log() {
            synchronized (lines) { return String.join(System.lineSeparator(), lines) + System.lineSeparator(); }
        }

        @Override public void close() throws InterruptedException {
            if (process.isAlive()) {
                process.destroy();
                if (!process.waitFor(3, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                    process.waitFor(3, TimeUnit.SECONDS);
                }
            }
            reader.join(2000);
        }
    }
}
