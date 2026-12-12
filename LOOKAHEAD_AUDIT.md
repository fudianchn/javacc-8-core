# Review LOOKAHEAD decisions

Compare a working grammar with a Git revision. Changing a caller from `Opt() <A> <B>` to `Opt() <A> <C>` can trigger a review of `LOOKAHEAD(2)` inside an unchanged `Opt()`.

## Run the CLI

1. Pick a Git SHA-1 repository. Use `HEAD` to review uncommitted edits.
2. Create an empty `evidence.tsv` for the first run.
3. Supply the core and generator JARs and replace the paths below. On Windows, separate JARs with `;`.

```sh
java -Xss4m -cp core.jar:java-generator.jar org.javacc.audit.LookaheadAudit \
  /path/to/repository HEAD /path/to/report /path/to/evidence.tsv \
  grammar/Commands.jjt /path/to/cache false false \
  policy regression/CommandsTest.java
```

| Position | Argument | Meaning |
| --- | --- | --- |
| 1, 2 | Repository, revision | Git root and baseline ref |
| 3, 4 | Report directory, evidence file | Output folder and existing TSV |
| 5, 6 | Grammar, cache directory | Repository-relative `.jj` or `.jjt` file and cache location |
| 7, 8 | `fail-on-findings`, `full-analysis` | Set the first to `true` to fail after reporting findings. Set the second to `true` to bypass caching and incremental reuse. |
| 9 onward | Optional watched paths | Extra repository-relative files or trees |

Both flags require `true` or `false`. Generation and validation errors always fail. Use `/` in repository-relative paths. Other paths resolve from the working directory.

## Review the output

1. Open `report.json`. If `needsReview` is true, check `changes`, `invalidatedEvidence` and `globalSignals`.
2. Locate each decision in `inventory.tsv` or `inventory.json`. Verify parser behavior and input consumption before removing a guard. The tool never rewrites the grammar.
3. For a new review, add a row with `pending` as its fingerprint and rerun. Check the proposed fingerprint in `binding-candidates.tsv` against the code and tests before accepting it.

Use one tab-separated evidence row per decision. Supply the anchor or unique production name, fingerprint, reason, regression reference and optional scope. Duplicate bindings and unknown scopes fail validation.

- `context` (default) covers callers, competing alternatives, probes, callees and continuations. Opaque Java and uncertain lexer behavior can invalidate prior reviews.
- `token-probe` requires one positive, unnested token restriction without predicates or Java side effects. Verify ASTs, continuations, errors and state or dialect guards separately.

## Cache and watched inputs

Production Java, resources, Maven and Gradle files, wrappers and configuration are watched automatically. List custom source roots, policy files and regression tests explicitly. Unwatched changes cannot invalidate evidence. Symlinked watched inputs are rejected.

Cache keys include grammar contents and path, runtime and loaded analyzer, core and generator artifacts. A hit skips JJTree, parsing and fixed-point analysis. Watched inputs are checked every run. Changed grammars undergo full JavaCC validation before FIRST, nullable, FOLLOW and decision reuse.

Checksummed entries store repeated strings once. Incompatible or corrupt entries trigger fresh analysis. Entries over 64 MiB stay uncached. Changing the analyzer or generator can invalidate evidence.

## Java API

```java
LookaheadAudit.audit(repository, baseRef, reportDirectory, evidenceFile,
        grammarPath, cacheDirectory, failOnFindings, full, additionalWatchedPaths);
```

Use `Path` for directories and the evidence file, `String` for both the ref and grammar path, and `List<String>` for watched paths. Run sequentially because JavaCC shares option state. Use a regular classpath. The CLI and API parse `.jj` directly and launch JJTree in a separate JVM for `.jjt`.

Core and CLI target Java 8. Generated-parser tests need JDK 11 or newer and a test-scoped Java generator.

The audit adapts JSqlParser's work under [Apache 2.0](LICENSE-APACHEV2). See [the original notice](LICENSE-LOOKAHEAD). Other JavaCC files retain their existing license.
