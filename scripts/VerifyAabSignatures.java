import java.nio.file.Path;
import java.security.CodeSigner;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Locale;
import java.util.jar.JarFile;

final class VerifyAabSignatures {
    public static void main(String[] args) throws Exception {
        if (args.length != 2 || !args[1].matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Usage: VerifyAabSignatures.java AAB expected-sha256");
        }
        var names = new HashSet<String>();
        var signatureFiles = new HashSet<String>();
        var signatureBlocks = new HashSet<String>();
        int payloads = 0;
        byte[] buffer = new byte[65536];
        var digest = MessageDigest.getInstance("SHA-256");
        try (var jar = new JarFile(Path.of(args[0]).toFile(), true)) {
            var entries = jar.entries();
            while (entries.hasMoreElements()) {
                var entry = entries.nextElement();
                String name = entry.getName();
                String path = entry.isDirectory() ? name.substring(0, name.length() - 1) : name;
                if (!names.add(name) || path.isEmpty() || path.contains("\\") || path.contains("\u0000")) {
                    throw new SecurityException("Duplicate or invalid archive entry");
                }
                for (String segment : path.split("/", -1)) {
                    if (segment.isEmpty() || segment.equals(".") || segment.equals("..")) {
                        throw new SecurityException("Noncanonical archive entry");
                    }
                }
                if (entry.isDirectory()) {
                    if (entry.getSize() != 0) throw new SecurityException("Nonempty directory entry");
                    continue;
                }
                // Only the standard JAR signing records are exempt from payload signing.
                String upper = name.toUpperCase(Locale.ROOT);
                if (upper.equals("META-INF/MANIFEST.MF")) {
                    if (!name.equals(upper)) throw new SecurityException("Noncanonical manifest");
                    continue;
                }
                if (upper.startsWith("META-INF/") && upper.indexOf('/', 9) < 0) {
                    String file = upper.substring(9);
                    if (file.startsWith("SIG-") || file.matches(".+\\.(SF|RSA|DSA|EC)")) {
                        if (!name.equals(upper) || !file.matches("[A-Z0-9_-]{1,8}\\.(SF|RSA|DSA|EC)")) {
                            throw new SecurityException("Unexpected JAR signing metadata");
                        }
                        String base = file.substring(0, file.lastIndexOf('.'));
                        var set = file.endsWith(".SF") ? signatureFiles : signatureBlocks;
                        if (!set.add(base)) throw new SecurityException("Duplicate signing metadata");
                        continue;
                    }
                }
                // JarFile validates entry digests lazily, only after reading through EOF.
                try (var input = jar.getInputStream(entry)) {
                    while (input.read(buffer) != -1) { }
                }
                CodeSigner[] signers = entry.getCodeSigners();
                if (signers == null || signers.length != 1) {
                    throw new SecurityException("Payload must have exactly one verified signer");
                }
                var leaf = signers[0].getSignerCertPath().getCertificates().get(0);
                String fingerprint = HexFormat.of().formatHex(digest.digest(leaf.getEncoded()));
                if (!fingerprint.equals(args[1])) throw new SecurityException("Unexpected signer certificate");
                payloads++;
            }
        }
        if (payloads == 0 || !names.contains("META-INF/MANIFEST.MF")
                || signatureFiles.size() != 1 || !signatureFiles.equals(signatureBlocks)) {
            throw new SecurityException("Missing or ambiguous AAB signing records");
        }
        System.out.println("Verified all " + payloads + " AAB payload entries against the pinned certificate.");
    }
}
