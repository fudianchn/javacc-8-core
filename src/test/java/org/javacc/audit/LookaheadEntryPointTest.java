package org.javacc.audit;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class LookaheadEntryPointTest {
    @TempDir
    Path root;

    private static final String GRAMMAR = "options { STATIC=false; }\n"
            + "PARSER_BEGIN(Commands) public class Commands {} PARSER_END(Commands)\n"
            + "TOKEN: { <OPEN: \"open\"> | <CLOSE: \"close\"> }\n"
            + "void Command():{} { (LOOKAHEAD(<OPEN>) <OPEN> | <CLOSE>) <EOF> }";

    private Path createRepository() throws Exception {
        Files.writeString(root.resolve("commands.jj"), GRAMMAR);
        Files.createDirectories(root.resolve("policy"));
        Files.writeString(root.resolve("policy/rules.ini"), "open=true\n");
        git("init", "-q");
        git("add", ".");
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "base");
        Path evidence = root.resolve("review.tsv");
        Files.writeString(evidence, "Command\tstale\tcommand dispatch\tcommand cases\n");
        return evidence;
    }

    @Test
    void changedWatchedDirectoryInvalidatesEvidenceOnCacheHit() throws Exception {
        Path evidence = createRepository();
        run("cold", evidence, true);
        assertFalse(Files.exists(root.resolve("cold/base/generated")));
        assertEquals(List.of("anchor\tproduction\tline\tcolumn\tamount\ttriage\ttokenProbe",
                "Command:42f9a2e4792ace1f\tCommand\t4\t32\t2147483647\treview-exact-token-probe\ttrue"),
                Files.readAllLines(root.resolve("cold/inventory.tsv")));
        Files.writeString(evidence, Files.readString(root.resolve("cold/binding-candidates.tsv")));
        String warm = run("warm", evidence, false);
        assertTrue(warm.contains("\"needsReview\":false"));
        assertTrue(warm.contains("\"jjtreeRuns\":0"));
        Files.writeString(root.resolve("policy/rules.ini"), "open=false\n");
        String changed = run("changed", evidence, false);
        assertTrue(changed.contains("\"frontEndCacheHit\":true"));
        assertTrue(changed.contains("\"javaCCParses\":0"));
        assertTrue(changed.contains("\"needsReview\":true"));
        assertTrue(changed.contains("production-Java-resources-or-build"));
    }

    @Test
    void failOnFindingsReportsWhereToReviewTheStaleDecision() throws Exception {
        Path evidence = createRepository();
        Path report = root.resolve("report");
        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> LookaheadAudit.main(new String[] {root.toString(), "HEAD", report.toString(),
                        evidence.toString(), "commands.jj", root.resolve("cache").toString(),
                        "TRUE", "False", "policy"}));
        assertTrue(error.getMessage().contains(report.resolve("report.json").toString()));
        assertTrue(Files.readString(report.resolve("report.json"))
                .contains("\"invalidatedEvidence\":[\"Command:"));
        assertEquals(GRAMMAR, Files.readString(root.resolve("commands.jj")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"../other.jj", "/tmp/other.jj", "commands.txt"})
    void unsupportedAndEscapingGrammarPathsFailBeforeAnalysis(String grammar) {
        assertThrows(IllegalArgumentException.class,
                () -> LookaheadAudit.audit(root, "HEAD", root.resolve("report"),
                        root.resolve("evidence"), grammar, root.resolve("cache"), false, false,
                        List.of()));
        assertFalse(Files.exists(root.resolve("report")));
    }

    @ParameterizedTest
    @CsvSource({"ture, false, fail-on-findings", "false, 1, full-analysis"})
    void invalidFlagsNameTheOptionBeforeAnalysis(String fail, String full, String option) {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> LookaheadAudit.main(new String[] {root.toString(), "HEAD",
                        root.resolve("report").toString(), "review.tsv", "commands.jj",
                        root.resolve("cache").toString(), fail, full}));
        assertTrue(error.getMessage().contains(option));
        assertFalse(Files.exists(root.resolve("report")));
    }

    @Test
    void duplicateEvidenceCannotHideAStaleReview() throws Exception {
        Path evidence = createRepository();
        run("first", evidence, false);
        String anchor = Files.readAllLines(root.resolve("first/inventory.tsv")).get(1).split("\t")[0];
        String current = Files.readString(root.resolve("first/binding-candidates.tsv"));
        Files.writeString(evidence,
                Files.readString(evidence) + current.replace("Command\t", anchor + "\t"));
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> LookaheadAudit.audit(root, "HEAD", root.resolve("second"), evidence,
                        "commands.jj", root.resolve("cache"), false, false, List.of("policy")));
        assertTrue(error.getMessage().contains(anchor));
        assertFalse(Files.exists(root.resolve("second/report.json")));
    }

    private String run(String output, Path evidence, boolean full) throws Exception {
        GeneratedLookaheadParser.run(root, "UTF-8", LookaheadAudit.class.getName(), root.toString(),
                "HEAD", root.resolve(output).toString(), evidence.toString(), "commands.jj",
                root.resolve("cache").toString(), "false", Boolean.toString(full), "policy/");
        return Files.readString(root.resolve(output + "/report.json"));
    }

    private void git(String... args) throws Exception {
        var command = new java.util.ArrayList<>(List.of("git", "-C", root.toString()));
        command.addAll(List.of(args));
        var process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), output);
    }
}
