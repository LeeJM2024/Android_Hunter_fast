package com.libhunter.libloom;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.BitSet;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * libloom-adapter: lightweight Java adapter for family/package/class candidate generation.
 *
 * Commands:
 *  - build-tpl-index --input <tpl_dir> --output <index_dir>
 *  - build-apk-profile --input <apk_path> --output <apk_profile_path>
 *  - query --apk-profile <apk_profile_path> --tpl-index <index_dir> --output <query_json>
 *  - query --apk <apk_path> --tpl-index <index_dir> --output <query_json>
 */
public class LibloomAdapter {
    private static final int SCHEMA_VERSION = 1;
    private static final String ALGO_VERSION = "libloom-adapter-0.1";
    private static final Pattern DEX_CLASS_DESC = Pattern.compile("L([A-Za-z0-9_$/]{3,});");
    private static final Pattern TOKEN_PATTERN = Pattern.compile("[A-Za-z0-9_]{2,}");

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            usage();
            System.exit(2);
            return;
        }
        String cmd = args[0].trim().toLowerCase(Locale.ROOT);
        Map<String, String> opts = parseOpts(args);

        switch (cmd) {
            case "build-tpl-index":
                runBuildTplIndex(opts);
                break;
            case "build-apk-profile":
                runBuildApkProfile(opts);
                break;
            case "query":
                runQuery(opts);
                break;
            default:
                System.err.println("Unknown command: " + cmd);
                usage();
                System.exit(2);
        }
    }

    private static void usage() {
        System.out.println("Usage:\n"
                + "  java -jar libloom-adapter.jar build-tpl-index --input <tpl_dir> --output <index_dir> [--pkg-m 4096 --pkg-k 6 --cls-m 1024 --cls-k 5]\n"
                + "  java -jar libloom-adapter.jar build-apk-profile --input <apk_path> --output <apk_profile_path> [--pkg-m 4096 --pkg-k 6 --cls-m 1024 --cls-k 5]\n"
                + "  java -jar libloom-adapter.jar query --apk-profile <apk_profile_path> --tpl-index <index_dir> --output <query_json> [--pkg-th 0.35 --cls-th 0.30]\n"
                + "  java -jar libloom-adapter.jar query --apk <apk_path> --tpl-index <index_dir> --output <query_json> [--pkg-th 0.35 --cls-th 0.30]");
    }

    private static Map<String, String> parseOpts(String[] args) {
        Map<String, String> opts = new HashMap<>();
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (!a.startsWith("--")) {
                continue;
            }
            String key = a.substring(2);
            String val = "true";
            if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                val = args[++i];
            }
            opts.put(key, val);
        }
        return opts;
    }

    private static void runBuildTplIndex(Map<String, String> opts) throws Exception {
        String input = requireOpt(opts, "input");
        String output = requireOpt(opts, "output");
        AdapterConfig config = AdapterConfig.from(opts);

        Path inputDir = Paths.get(input).toAbsolutePath().normalize();
        Path outputDir = Paths.get(output).toAbsolutePath().normalize();
        Files.createDirectories(outputDir);

        TplIndex tplIndex = new TplIndex();
        tplIndex.schemaVersion = SCHEMA_VERSION;
        tplIndex.algorithmVersion = ALGO_VERSION;
        tplIndex.builtAt = Instant.now().toString();
        tplIndex.config = config;
        tplIndex.configHash = sha256(config.toCanonicalString());
        tplIndex.inputRoot = inputDir.toString();

        List<Path> familyDirs = new ArrayList<>();
        try {
            Files.list(inputDir).forEach(p -> {
                if (Files.isDirectory(p)) {
                    familyDirs.add(p);
                }
            });
        } catch (IOException e) {
            throw new IOException("Failed to list input dir: " + inputDir, e);
        }
        Collections.sort(familyDirs);

        int totalVersions = 0;
        for (Path familyDir : familyDirs) {
            String family = familyDir.getFileName().toString();
            FamilyIndex fi = buildFamilyIndex(inputDir, family, familyDir, config);
            if (!fi.versions.isEmpty()) {
                tplIndex.families.put(family, fi);
                totalVersions += fi.versions.size();
            }
        }

        Path binPath = outputDir.resolve("tpl_index.bin");
        try (ObjectOutputStream oos = new ObjectOutputStream(new BufferedOutputStream(new FileOutputStream(binPath.toFile())))) {
            oos.writeObject(tplIndex);
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("schema_version", SCHEMA_VERSION);
        summary.put("algorithm_version", ALGO_VERSION);
        summary.put("built_at", tplIndex.builtAt);
        summary.put("input_root", tplIndex.inputRoot);
        summary.put("config_hash", tplIndex.configHash);
        summary.put("config", config.toMap());
        summary.put("family_count", tplIndex.families.size());
        summary.put("version_count", totalVersions);
        summary.put("index_bin", binPath.toString());

        Map<String, Object> famSummary = new TreeMap<>();
        for (Map.Entry<String, FamilyIndex> e : tplIndex.families.entrySet()) {
            FamilyIndex fi = e.getValue();
            Map<String, Object> f = new LinkedHashMap<>();
            f.put("version_count", fi.versions.size());
            f.put("package_count", fi.aggregatePackageCount);
            f.put("class_count", fi.aggregateClassCount);
            f.put("artifact_hash", fi.familyHash);
            famSummary.put(e.getKey(), f);
        }
        summary.put("families", famSummary);

        writeJson(outputDir.resolve("tpl_index.meta.json"), summary);
        System.out.println("OK build-tpl-index families=" + tplIndex.families.size() + " versions=" + totalVersions + " output=" + outputDir);
    }

    private static FamilyIndex buildFamilyIndex(Path inputRoot, String family, Path familyDir, AdapterConfig config) throws Exception {
        FamilyIndex fi = new FamilyIndex();
        fi.family = family;

        List<Path> versionFiles = new ArrayList<>();
        Files.walkFileTree(familyDir, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (isCodeArtifact(file.getFileName().toString())) {
                    versionFiles.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });

        Collections.sort(versionFiles);
        MessageDigest digest = sha256Digest();
        Set<String> pkgUnion = new HashSet<>();
        int classCount = 0;

        for (Path vf : versionFiles) {
            String rel = inputRoot.relativize(vf).toString().replace('\\', '/');
            ArtifactProfile ap = buildArtifactProfile(vf, rel, config);
            fi.versions.put(rel, ap);
            pkgUnion.addAll(ap.packages.keySet());
            classCount += ap.totalClasses;
            digest.update(rel.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0x1f);
            digest.update(ap.profileHash.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0x2f);
        }

        fi.aggregatePackageCount = pkgUnion.size();
        fi.aggregateClassCount = classCount;
        fi.familyHash = hex(digest.digest());
        return fi;
    }

    private static void runBuildApkProfile(Map<String, String> opts) throws Exception {
        String input = requireOpt(opts, "input");
        String output = requireOpt(opts, "output");
        AdapterConfig config = AdapterConfig.from(opts);

        Path inputPath = Paths.get(input).toAbsolutePath().normalize();
        Path outPath = Paths.get(output).toAbsolutePath().normalize();
        if (outPath.getParent() != null) {
            Files.createDirectories(outPath.getParent());
        }

        ArtifactProfile profile = buildArtifactProfile(inputPath, inputPath.getFileName().toString(), config);

        Path binPath = sidecarBinPath(outPath);
        try (ObjectOutputStream oos = new ObjectOutputStream(new BufferedOutputStream(new FileOutputStream(binPath.toFile())))) {
            oos.writeObject(profile);
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("schema_version", SCHEMA_VERSION);
        summary.put("algorithm_version", ALGO_VERSION);
        summary.put("input_path", inputPath.toString());
        summary.put("generated_at", Instant.now().toString());
        summary.put("config_hash", sha256(config.toCanonicalString()));
        summary.put("config", config.toMap());
        summary.put("artifact_id", profile.artifactId);
        summary.put("artifact_hash", profile.profileHash);
        summary.put("package_count", profile.packages.size());
        summary.put("class_count", profile.totalClasses);
        summary.put("profile_bin", binPath.toString());
        writeJson(outPath, summary);

        System.out.println("OK build-apk-profile packages=" + profile.packages.size() + " classes=" + profile.totalClasses + " output=" + outPath);
    }

    private static void runQuery(Map<String, String> opts) throws Exception {
        String tplIndexDir = requireOpt(opts, "tpl-index");
        String output = requireOpt(opts, "output");

        double pkgTh = parseDouble(opts.get("pkg-th"), 0.35);
        double clsTh = parseDouble(opts.get("cls-th"), 0.30);
        int maxPkgCand = parseInt(opts.get("max-pkg-cand"), 18);
        int maxClsCand = parseInt(opts.get("max-cls-cand"), 12);
        int maxPkgScan = parseInt(opts.get("max-pkg-scan"), 64);
        int maxClsScanPerPkg = parseInt(opts.get("max-cls-scan-per-pkg"), 12);
        int maxPkgForClassPhase = parseInt(opts.get("max-pkg-for-class-phase"), 4);
        int perFamilyVersions = parseInt(opts.get("per-family-versions"), 3);
        double familyKeepThreshold = parseDouble(opts.get("family-keep-th"), 0.02);
        boolean assumeSafeHints = parseBool(opts.get("assume-safe-hints"), false);

        ArtifactProfile apkProfile;
        if (opts.containsKey("apk-profile")) {
            Path p = Paths.get(opts.get("apk-profile")).toAbsolutePath().normalize();
            Path bin = p;
            if (!p.toString().endsWith(".bin")) {
                Path side = sidecarBinPath(p);
                if (Files.exists(side)) {
                    bin = side;
                }
            }
            apkProfile = readArtifactProfile(bin);
        } else if (opts.containsKey("apk")) {
            AdapterConfig config = AdapterConfig.from(opts);
            Path apkPath = Paths.get(opts.get("apk")).toAbsolutePath().normalize();
            apkProfile = buildArtifactProfile(apkPath, apkPath.getFileName().toString(), config);
        } else {
            throw new IllegalArgumentException("query requires --apk-profile or --apk");
        }

        Path indexBin = Paths.get(tplIndexDir).toAbsolutePath().normalize().resolve("tpl_index.bin");
        TplIndex index;
        try (ObjectInputStream ois = new ObjectInputStream(new BufferedInputStream(new FileInputStream(indexBin.toFile())))) {
            index = (TplIndex) ois.readObject();
        }
        ApkRuntimeIndex apkRuntime = ApkRuntimeIndex.from(apkProfile, maxClsScanPerPkg);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("schema_version", SCHEMA_VERSION);
        out.put("algorithm_version", ALGO_VERSION);
        out.put("query_at", Instant.now().toString());
        out.put("apk_artifact_id", apkProfile.artifactId);
        out.put("apk_artifact_hash", apkProfile.profileHash);
        out.put("tpl_index_hash", index.configHash);

        Map<String, Double> familyScores = new TreeMap<>();
        List<Map.Entry<String, Double>> rankedFamilies = new ArrayList<>();
        Map<String, Object> familyDetails = new TreeMap<>();

        int totalPkgPairs = 0;
        int totalClassCandidates = 0;

        for (Map.Entry<String, FamilyIndex> fe : index.families.entrySet()) {
            String family = fe.getKey();
            FamilyIndex fi = fe.getValue();

            VersionEvaluation best = null;
            Map<String, Object> versionScores = new TreeMap<>();

            List<String> versionIds = pickRepresentativeVersions(fi.versions, perFamilyVersions);
            for (String versionId : versionIds) {
                ArtifactProfile lib = fi.versions.get(versionId);
                if (lib == null) {
                    continue;
                }
                VersionEvaluation eval = evaluateVersion(
                        lib,
                        apkProfile,
                        apkRuntime,
                        pkgTh,
                        clsTh,
                        maxPkgCand,
                        maxClsCand,
                        maxPkgScan,
                        maxClsScanPerPkg,
                        maxPkgForClassPhase
                );
                versionScores.put(versionId, eval.toScoreMap());
                if (best == null || eval.finalScore > best.finalScore) {
                    best = eval;
                }
            }

            if (best == null) {
                continue;
            }

            double score = best.finalScore;
            familyScores.put(family, score);
            rankedFamilies.add(Map.entry(family, score));

            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("best_version", best.versionId);
            detail.put("family_score", score);
            detail.put("package_coverage", best.packageCoverage);
            detail.put("class_coverage", best.classCoverage);
            detail.put("candidate_package_pairs", best.candidatePackagePairs);
            detail.put("candidate_classes", best.candidateClasses);
            detail.put("package_candidates_count", best.packageCandidateCount);
            detail.put("class_candidates_count", best.classCandidateCount);
            detail.put("safe_signals", best.safeSignals(assumeSafeHints));
            detail.put("version_scores", versionScores);

            totalPkgPairs += best.packageCandidateCount;
            totalClassCandidates += best.classCandidateCount;
            familyDetails.put(family, detail);
        }

        rankedFamilies.sort((a, b) -> Double.compare(b.getValue(), a.getValue()));
        List<String> familyCandidates = new ArrayList<>();
        for (Map.Entry<String, Double> e : rankedFamilies) {
            if (e.getValue() >= familyKeepThreshold) {
                familyCandidates.add(e.getKey());
            }
        }

        out.put("family_scores", familyScores);
        out.put("family_ranking", toFamilyRanking(rankedFamilies));
        out.put("family_candidates", familyCandidates);
        out.put("family_details", familyDetails);

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("total_families", index.families.size());
        stats.put("surviving_families", familyCandidates.size());
        stats.put("pkg_candidate_pairs", totalPkgPairs);
        stats.put("class_candidates", totalClassCandidates);
        stats.put("family_keep_threshold", familyKeepThreshold);
        stats.put("pkg_threshold", pkgTh);
        stats.put("class_threshold", clsTh);
        stats.put("max_pkg_scan", maxPkgScan);
        stats.put("max_cls_scan_per_pkg", maxClsScanPerPkg);
        stats.put("max_pkg_for_class_phase", maxPkgForClassPhase);
        stats.put("per_family_versions", perFamilyVersions);
        out.put("stats", stats);

        Path outPath = Paths.get(output).toAbsolutePath().normalize();
        if (outPath.getParent() != null) {
            Files.createDirectories(outPath.getParent());
        }
        writeJson(outPath, out);

        System.out.println("OK query families=" + familyCandidates.size() + " pkgPairs=" + totalPkgPairs + " classCandidates=" + totalClassCandidates + " output=" + outPath);
    }

    private static List<Map<String, Object>> toFamilyRanking(List<Map.Entry<String, Double>> ranked) {
        List<Map<String, Object>> out = new ArrayList<>();
        int rank = 1;
        for (Map.Entry<String, Double> e : ranked) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("rank", rank++);
            row.put("family", e.getKey());
            row.put("score", e.getValue());
            out.add(row);
        }
        return out;
    }

    private static ArtifactProfile readArtifactProfile(Path binPath) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(new BufferedInputStream(new FileInputStream(binPath.toFile())))) {
            return (ArtifactProfile) ois.readObject();
        }
    }

    private static VersionEvaluation evaluateVersion(
            ArtifactProfile lib,
            ArtifactProfile apk,
            ApkRuntimeIndex apkRuntime,
            double pkgTh,
            double clsTh,
            int maxPkgCand,
            int maxClsCand,
            int maxPkgScan,
            int maxClsScanPerPkg,
            int maxPkgForClassPhase
    ) {
        VersionEvaluation out = new VersionEvaluation();
        out.versionId = lib.artifactId;

        Map<String, List<PackageScore>> pkgCandidates = new LinkedHashMap<>();
        int matchedPackages = 0;

        for (Map.Entry<String, PackageProfile> lp : lib.packages.entrySet()) {
            String lpkg = lp.getKey();
            PackageProfile lb = lp.getValue();

            List<PackageScore> scores = new ArrayList<>();
            List<String> apkgCandidates = apkRuntime.candidatePackagesForLibPackage(lpkg, maxPkgScan);
            for (String apkg : apkgCandidates) {
                PackageProfile ab = apk.packages.get(apkg);
                if (ab == null) {
                    continue;
                }
                Similarity sim = similarity(lb.packageBloom, ab.packageBloom);
                double contain = sim.containment;
                if ((contain >= pkgTh && sim.jaccard >= 0.08) || lpkg.equals(apkg)) {
                    scores.add(new PackageScore(apkg, contain));
                }
            }

            scores.sort((a, b) -> Double.compare(b.score, a.score));
            if (scores.size() > maxPkgCand) {
                scores = new ArrayList<>(scores.subList(0, maxPkgCand));
            }
            if (!scores.isEmpty()) {
                matchedPackages++;
                pkgCandidates.put(lpkg, scores);
            }
        }

        out.packageCoverage = lib.packages.isEmpty() ? 0.0 : (matchedPackages / (double) lib.packages.size());

        Map<String, List<String>> classCandidates = new LinkedHashMap<>();
        int matchedClasses = 0;
        int classCandidateCount = 0;

        for (Map.Entry<String, PackageProfile> lp : lib.packages.entrySet()) {
            String lpkg = lp.getKey();
            PackageProfile libPkg = lp.getValue();
            List<PackageScore> apkgScores = pkgCandidates.getOrDefault(lpkg, Collections.emptyList());
            Set<String> allowedApkgs = new HashSet<>();
            for (PackageScore ps : apkgScores) {
                allowedApkgs.add(ps.pkg);
                if (allowedApkgs.size() >= Math.max(1, maxPkgForClassPhase)) {
                    break;
                }
            }
            if (allowedApkgs.isEmpty()) {
                int count = 0;
                for (String p : apk.packages.keySet()) {
                    allowedApkgs.add(p);
                    count++;
                    if (count >= Math.max(1, maxPkgForClassPhase)) {
                        break;
                    }
                }
            }

            for (Map.Entry<String, BloomBitVector> lc : libPkg.classBlooms.entrySet()) {
                String lclass = lc.getKey();
                BloomBitVector lbloom = lc.getValue();

                List<ClassScore> cands = new ArrayList<>();
                String lSimple = simpleClassName(lclass);
                for (String apkg : allowedApkgs) {
                    List<String> apkClassCandidates = apkRuntime.candidateClassesForLibClass(apkg, lSimple, maxClsScanPerPkg);
                    for (String aclass : apkClassCandidates) {
                        BloomBitVector abloom = apkRuntime.classBloom(apkg, aclass);
                        if (abloom == null) {
                            continue;
                        }

                        Similarity sim = similarity(lbloom, abloom);
                        double s = sim.containment;
                        boolean simpleNameMatch = simpleClassName(aclass).equals(lSimple);
                        if (simpleNameMatch || (s >= clsTh && sim.jaccard >= 0.12)) {
                            cands.add(new ClassScore(aclass, s));
                        }
                    }
                }

                cands.sort((a, b) -> Double.compare(b.score, a.score));
                if (cands.size() > maxClsCand) {
                    cands = new ArrayList<>(cands.subList(0, maxClsCand));
                }
                if (!cands.isEmpty()) {
                    matchedClasses++;
                    List<String> names = new ArrayList<>();
                    for (ClassScore cs : cands) {
                        names.add(cs.clazz);
                    }
                    classCandidateCount += names.size();
                    classCandidates.put(lclass, names);
                }
            }
        }

        out.classCoverage = lib.totalClasses <= 0 ? 0.0 : (matchedClasses / (double) lib.totalClasses);
        out.finalScore = out.packageCoverage * 0.55 + out.classCoverage * 0.45;
        out.packageCandidateCount = pkgCandidates.values().stream().mapToInt(List::size).sum();
        out.classCandidateCount = classCandidateCount;

        out.candidatePackagePairs = new LinkedHashMap<>();
        for (Map.Entry<String, List<PackageScore>> e : pkgCandidates.entrySet()) {
            List<String> pkgs = new ArrayList<>();
            for (PackageScore ps : e.getValue()) {
                pkgs.add(ps.pkg);
            }
            out.candidatePackagePairs.put(e.getKey(), pkgs);
        }
        out.candidateClasses = classCandidates;

        out.missingPackages = Math.max(0, lib.packages.size() - matchedPackages);
        out.missingClasses = Math.max(0, lib.totalClasses - matchedClasses);
        return out;
    }

    private static List<String> pickRepresentativeVersions(Map<String, ArtifactProfile> versions, int maxPerFamily) {
        List<String> ids = new ArrayList<>(versions.keySet());
        ids.sort(Comparator.naturalOrder());
        if (maxPerFamily <= 0 || ids.size() <= maxPerFamily) {
            return ids;
        }
        LinkedHashSet<String> reps = new LinkedHashSet<>();
        reps.add(ids.get(0));
        reps.add(ids.get(ids.size() - 1));
        reps.add(ids.get(ids.size() / 2));
        int stride = Math.max(1, ids.size() / maxPerFamily);
        for (int i = stride; i < ids.size() && reps.size() < maxPerFamily; i += stride) {
            reps.add(ids.get(i));
        }
        return new ArrayList<>(reps);
    }

    private static Similarity similarity(BloomBitVector left, BloomBitVector right) {
        if (left == null || right == null) {
            return Similarity.ZERO;
        }
        int lBits = left.cardinality;
        if (lBits <= 0) {
            return Similarity.ZERO;
        }
        BitSet copy = (BitSet) left.bits.clone();
        copy.and(right.bits);
        int overlap = copy.cardinality();
        int union = left.cardinality + right.cardinality - overlap;
        double containment = overlap / (double) Math.max(1, left.cardinality);
        double jaccard = overlap / (double) Math.max(1, union);
        return new Similarity(containment, jaccard);
    }

    private static ArtifactProfile buildArtifactProfile(Path path, String artifactId, AdapterConfig config) throws Exception {
        Set<String> classNames = new LinkedHashSet<>();
        collectClassNames(path, classNames);

        ArtifactProfile profile = new ArtifactProfile();
        profile.artifactId = artifactId;
        profile.sourcePath = path.toString();
        profile.schemaVersion = SCHEMA_VERSION;
        profile.algorithmVersion = ALGO_VERSION;
        profile.configHash = sha256(config.toCanonicalString());

        Map<String, PackageProfile> pkgMap = new TreeMap<>();
        MessageDigest digest = sha256Digest();

        for (String clazz : classNames) {
            String pkg = packageName(clazz);
            if (pkg.isEmpty()) {
                continue;
            }
            PackageProfile pp = pkgMap.computeIfAbsent(pkg, k -> new PackageProfile());

            Set<String> feats = featuresForClass(clazz);
            BloomBitVector cBloom = BloomBitVector.fromFeatures(feats, config.classM, config.classK);
            pp.classBlooms.put(clazz, cBloom);
            pp.classCount += 1;

            for (String f : feats) {
                pp.packageFeatures.add(f);
            }

            digest.update(clazz.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0x1f);
            digest.update(cBloom.signatureBytes());
            digest.update((byte) 0x2f);
        }

        int totalClasses = 0;
        for (Map.Entry<String, PackageProfile> e : pkgMap.entrySet()) {
            PackageProfile pp = e.getValue();
            pp.packageBloom = BloomBitVector.fromFeatures(pp.packageFeatures, config.packageM, config.packageK);
            totalClasses += pp.classCount;
            pp.packageFeatures.clear();
        }

        profile.packages = pkgMap;
        profile.totalClasses = totalClasses;
        profile.profileHash = hex(digest.digest());
        return profile;
    }

    private static void collectClassNames(Path path, Set<String> out) throws IOException {
        if (!Files.exists(path)) {
            return;
        }
        if (Files.isDirectory(path)) {
            Files.walkFileTree(path, new SimpleFileVisitor<Path>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                    if (isCodeArtifact(file.getFileName().toString())) {
                        collectFromFile(file, out);
                    }
                    return FileVisitResult.CONTINUE;
                }
            });
            return;
        }
        collectFromFile(path, out);
    }

    private static void collectFromFile(Path file, Set<String> out) throws IOException {
        String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
        byte[] data = Files.readAllBytes(file);
        if (name.endsWith(".class")) {
            String cls = classNameFromClassPath(file.getFileName().toString());
            if (!cls.isEmpty()) {
                out.add(cls);
            }
            return;
        }
        if (name.endsWith(".dex")) {
            collectClassNamesFromDexBytes(data, out);
            return;
        }
        if (name.endsWith(".apk") || name.endsWith(".aar") || name.endsWith(".jar") || name.endsWith(".zip")) {
            collectFromZipBytes(data, out);
        }
    }

    private static void collectFromZipBytes(byte[] data, Set<String> out) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(new BufferedInputStream(new java.io.ByteArrayInputStream(data)))) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                if (ze.isDirectory()) {
                    continue;
                }
                String entry = ze.getName();
                String lower = entry.toLowerCase(Locale.ROOT);
                byte[] bytes = readAll(zis);

                if (lower.endsWith(".class")) {
                    String cls = classNameFromClassPath(entry);
                    if (!cls.isEmpty()) {
                        out.add(cls);
                    }
                } else if (lower.endsWith(".dex")) {
                    collectClassNamesFromDexBytes(bytes, out);
                } else if (lower.endsWith(".jar") || lower.endsWith(".aar") || lower.endsWith(".apk") || lower.endsWith(".zip")) {
                    collectFromZipBytes(bytes, out);
                }
            }
        }
    }

    private static void collectClassNamesFromDexBytes(byte[] data, Set<String> out) {
        String s = new String(data, StandardCharsets.ISO_8859_1);
        Matcher m = DEX_CLASS_DESC.matcher(s);
        while (m.find()) {
            String raw = m.group(1);
            if (raw == null || raw.isEmpty()) {
                continue;
            }
            if (!raw.contains("/")) {
                continue;
            }
            String cls = raw.replace('/', '.').replace('$', '.');
            if (cls.startsWith("java.") || cls.startsWith("javax.") || cls.startsWith("android.")) {
                continue;
            }
            if (cls.length() < 3 || cls.length() > 260) {
                continue;
            }
            out.add(cls);
        }
    }

    private static boolean isCodeArtifact(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        return n.endsWith(".dex") || n.endsWith(".apk") || n.endsWith(".aar") || n.endsWith(".jar") || n.endsWith(".class") || n.endsWith(".zip");
    }

    private static String classNameFromClassPath(String p) {
        String s = p.replace('\\', '/');
        if (!s.endsWith(".class")) {
            return "";
        }
        s = s.substring(0, s.length() - ".class".length());
        if (s.contains("/")) {
            s = s.replace('/', '.');
        }
        s = s.replace('$', '.');
        if (s.startsWith("java.") || s.startsWith("javax.") || s.startsWith("android.")) {
            return "";
        }
        return s;
    }

    private static Set<String> featuresForClass(String clazz) {
        Set<String> out = new LinkedHashSet<>();
        String low = clazz.toLowerCase(Locale.ROOT);
        out.add("fq:" + low);

        String simple = simpleClassName(clazz).toLowerCase(Locale.ROOT);
        if (!simple.isEmpty()) {
            out.add("cls:" + simple);
        }

        String pkg = packageName(clazz).toLowerCase(Locale.ROOT);
        for (String seg : pkg.split("\\.")) {
            String t = seg.trim();
            if (t.length() >= 2) {
                out.add("pkg:" + t);
            }
            out.addAll(grams("pkggram:", t, 3));
        }

        for (String token : splitTokens(simple)) {
            if (token.length() >= 2) {
                out.add("tok:" + token);
            }
            out.addAll(grams("tokgram:", token, 3));
        }

        return out;
    }

    private static List<String> splitTokens(String text) {
        if (text == null) {
            return Collections.emptyList();
        }
        String normalized = text.replaceAll("([a-z])([A-Z])", "$1_$2").toLowerCase(Locale.ROOT);
        List<String> out = new ArrayList<>();
        Matcher m = TOKEN_PATTERN.matcher(normalized);
        while (m.find()) {
            out.add(m.group().toLowerCase(Locale.ROOT));
        }
        return out;
    }

    private static List<String> grams(String prefix, String text, int n) {
        List<String> out = new ArrayList<>();
        if (text == null) {
            return out;
        }
        String t = text.toLowerCase(Locale.ROOT);
        if (t.length() < n) {
            return out;
        }
        for (int i = 0; i + n <= t.length(); i++) {
            out.add(prefix + t.substring(i, i + n));
        }
        return out;
    }

    private static String packageName(String className) {
        int i = className.lastIndexOf('.');
        if (i <= 0) {
            return "";
        }
        return className.substring(0, i);
    }

    private static String simpleClassName(String className) {
        int i = className.lastIndexOf('.');
        if (i < 0 || i + 1 >= className.length()) {
            return className;
        }
        return className.substring(i + 1);
    }

    private static String requireOpt(Map<String, String> opts, String key) {
        String v = opts.get(key);
        if (v == null || v.trim().isEmpty()) {
            throw new IllegalArgumentException("Missing required option --" + key);
        }
        return v;
    }

    private static int parseInt(String s, int d) {
        if (s == null || s.trim().isEmpty()) {
            return d;
        }
        try {
            return Integer.parseInt(s.trim());
        } catch (Exception e) {
            return d;
        }
    }

    private static double parseDouble(String s, double d) {
        if (s == null || s.trim().isEmpty()) {
            return d;
        }
        try {
            return Double.parseDouble(s.trim());
        } catch (Exception e) {
            return d;
        }
    }

    private static boolean parseBool(String s, boolean d) {
        if (s == null) {
            return d;
        }
        String v = s.trim().toLowerCase(Locale.ROOT);
        if (v.equals("1") || v.equals("true") || v.equals("yes") || v.equals("on")) {
            return true;
        }
        if (v.equals("0") || v.equals("false") || v.equals("no") || v.equals("off")) {
            return false;
        }
        return d;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        byte[] buf = new byte[8192];
        int n;
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static Path sidecarBinPath(Path jsonOrOutPath) {
        String p = jsonOrOutPath.toString();
        if (p.endsWith(".bin")) {
            return jsonOrOutPath;
        }
        return Paths.get(p + ".bin");
    }

    private static MessageDigest sha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    private static String sha256(String text) {
        MessageDigest d = sha256Digest();
        d.update(text.getBytes(StandardCharsets.UTF_8));
        return hex(d.digest());
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte bb : b) {
            sb.append(String.format("%02x", bb));
        }
        return sb.toString();
    }

    private static void writeJson(Path path, Object value) throws IOException {
        try (PrintWriter pw = new PrintWriter(new OutputStreamWriter(new FileOutputStream(path.toFile()), StandardCharsets.UTF_8))) {
            pw.println(toJson(value));
        }
    }

    @SuppressWarnings("unchecked")
    private static String toJson(Object v) {
        if (v == null) {
            return "null";
        }
        if (v instanceof String) {
            return quote((String) v);
        }
        if (v instanceof Number || v instanceof Boolean) {
            return String.valueOf(v);
        }
        if (v instanceof Map) {
            StringBuilder sb = new StringBuilder();
            sb.append("{");
            boolean first = true;
            for (Map.Entry<Object, Object> e : ((Map<Object, Object>) v).entrySet()) {
                if (!first) {
                    sb.append(",");
                }
                first = false;
                sb.append(quote(String.valueOf(e.getKey()))).append(":").append(toJson(e.getValue()));
            }
            sb.append("}");
            return sb.toString();
        }
        if (v instanceof Iterable) {
            StringBuilder sb = new StringBuilder();
            sb.append("[");
            boolean first = true;
            for (Object item : (Iterable<?>) v) {
                if (!first) {
                    sb.append(",");
                }
                first = false;
                sb.append(toJson(item));
            }
            sb.append("]");
            return sb.toString();
        }
        return quote(String.valueOf(v));
    }

    private static String quote(String s) {
        StringBuilder sb = new StringBuilder();
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    // -------------------- Models --------------------

    static class AdapterConfig implements Serializable {
        int packageM = 4096;
        int packageK = 6;
        int classM = 1024;
        int classK = 5;

        static AdapterConfig from(Map<String, String> opts) {
            AdapterConfig c = new AdapterConfig();
            c.packageM = parseInt(opts.get("pkg-m"), c.packageM);
            c.packageK = parseInt(opts.get("pkg-k"), c.packageK);
            c.classM = parseInt(opts.get("cls-m"), c.classM);
            c.classK = parseInt(opts.get("cls-k"), c.classK);
            c.packageM = Math.max(64, c.packageM);
            c.classM = Math.max(64, c.classM);
            c.packageK = Math.max(1, c.packageK);
            c.classK = Math.max(1, c.classK);
            return c;
        }

        String toCanonicalString() {
            return "packageM=" + packageM + ";packageK=" + packageK + ";classM=" + classM + ";classK=" + classK + ";algo=" + ALGO_VERSION;
        }

        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("package_m", packageM);
            m.put("package_k", packageK);
            m.put("class_m", classM);
            m.put("class_k", classK);
            return m;
        }
    }

    static class TplIndex implements Serializable {
        int schemaVersion;
        String algorithmVersion;
        String builtAt;
        String inputRoot;
        String configHash;
        AdapterConfig config;
        Map<String, FamilyIndex> families = new TreeMap<>();
    }

    static class FamilyIndex implements Serializable {
        String family;
        String familyHash;
        int aggregatePackageCount;
        int aggregateClassCount;
        Map<String, ArtifactProfile> versions = new TreeMap<>();
    }

    static class ArtifactProfile implements Serializable {
        int schemaVersion;
        String algorithmVersion;
        String artifactId;
        String sourcePath;
        String configHash;
        String profileHash;
        int totalClasses;
        Map<String, PackageProfile> packages = new TreeMap<>();
    }

    static class PackageProfile implements Serializable {
        BloomBitVector packageBloom;
        int classCount;
        Map<String, BloomBitVector> classBlooms = new TreeMap<>();
        transient Set<String> packageFeatures = new LinkedHashSet<>();
    }

    static class BloomBitVector implements Serializable {
        int m;
        int k;
        int cardinality;
        int featureCount;
        BitSet bits;

        static BloomBitVector fromFeatures(Set<String> feats, int m, int k) {
            BloomBitVector v = new BloomBitVector();
            v.m = m;
            v.k = k;
            v.bits = new BitSet(m);
            v.featureCount = feats.size();
            for (String f : feats) {
                int[] hs = hashes(f, k, m);
                for (int h : hs) {
                    v.bits.set(h);
                }
            }
            v.cardinality = v.bits.cardinality();
            return v;
        }

        byte[] signatureBytes() {
            byte[] data = bits.toByteArray();
            byte[] out = new byte[16 + data.length];
            java.nio.ByteBuffer bb = java.nio.ByteBuffer.wrap(out);
            bb.putInt(m);
            bb.putInt(k);
            bb.putInt(cardinality);
            bb.putInt(featureCount);
            bb.put(data);
            return out;
        }

        static int[] hashes(String f, int k, int mod) {
            byte[] digest = sha256Digest().digest(f.getBytes(StandardCharsets.UTF_8));
            int[] out = new int[k];
            for (int i = 0; i < k; i++) {
                int p = (i * 4) % (digest.length - 3);
                int val = ((digest[p] & 0xff) << 24) | ((digest[p + 1] & 0xff) << 16) | ((digest[p + 2] & 0xff) << 8) | (digest[p + 3] & 0xff);
                if (val < 0) {
                    val = -val;
                }
                out[i] = val % mod;
            }
            return out;
        }
    }

    static class PackageScore {
        final String pkg;
        final double score;

        PackageScore(String pkg, double score) {
            this.pkg = pkg;
            this.score = score;
        }
    }

    static class ClassScore {
        final String clazz;
        final double score;

        ClassScore(String clazz, double score) {
            this.clazz = clazz;
            this.score = score;
        }
    }

    static class Similarity {
        static final Similarity ZERO = new Similarity(0.0, 0.0);
        final double containment;
        final double jaccard;

        Similarity(double containment, double jaccard) {
            this.containment = containment;
            this.jaccard = jaccard;
        }
    }

    static class VersionEvaluation {
        String versionId;
        double packageCoverage;
        double classCoverage;
        double finalScore;
        int packageCandidateCount;
        int classCandidateCount;
        int missingPackages;
        int missingClasses;
        Map<String, List<String>> candidatePackagePairs = new LinkedHashMap<>();
        Map<String, List<String>> candidateClasses = new LinkedHashMap<>();

        Map<String, Object> safeSignals(boolean assumeSafeHints) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ub_safe", assumeSafeHints);
            m.put("package_coverage_upper_hint", packageCoverage);
            m.put("class_coverage_upper_hint", classCoverage);
            m.put("missing_packages", missingPackages);
            m.put("missing_classes", missingClasses);
            m.put("candidate_package_pairs", packageCandidateCount);
            m.put("candidate_classes", classCandidateCount);
            return m;
        }

        Map<String, Object> toScoreMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("score", finalScore);
            m.put("package_coverage", packageCoverage);
            m.put("class_coverage", classCoverage);
            m.put("package_candidates_count", packageCandidateCount);
            m.put("class_candidates_count", classCandidateCount);
            m.put("missing_packages", missingPackages);
            m.put("missing_classes", missingClasses);
            return m;
        }
    }

    static class ApkRuntimeIndex {
        final Map<String, List<String>> packagesByLeaf = new HashMap<>();
        final Map<Integer, List<String>> packagesByDepth = new HashMap<>();
        final Map<String, Map<String, List<String>>> classesBySimpleInPackage = new HashMap<>();
        final Map<String, List<String>> classSamplesByPackage = new HashMap<>();
        final Map<String, Map<String, BloomBitVector>> classBloomsByPackage = new HashMap<>();
        final int samplePerPackage;

        ApkRuntimeIndex(int samplePerPackage) {
            this.samplePerPackage = Math.max(8, samplePerPackage);
        }

        static ApkRuntimeIndex from(ArtifactProfile apk, int samplePerPackage) {
            ApkRuntimeIndex idx = new ApkRuntimeIndex(samplePerPackage);
            for (Map.Entry<String, PackageProfile> pe : apk.packages.entrySet()) {
                String pkg = pe.getKey();
                PackageProfile pp = pe.getValue();

                String leaf = packageLeaf(pkg);
                idx.packagesByLeaf.computeIfAbsent(leaf, k -> new ArrayList<>()).add(pkg);
                int depth = packageDepth(pkg);
                idx.packagesByDepth.computeIfAbsent(depth, k -> new ArrayList<>()).add(pkg);

                Map<String, List<String>> bySimple = new HashMap<>();
                List<String> sample = new ArrayList<>();
                Map<String, BloomBitVector> bloomMap = new HashMap<>();
                int sCount = 0;
                for (Map.Entry<String, BloomBitVector> ce : pp.classBlooms.entrySet()) {
                    String clazz = ce.getKey();
                    bloomMap.put(clazz, ce.getValue());

                    String simple = simpleClassName(clazz);
                    bySimple.computeIfAbsent(simple, k -> new ArrayList<>()).add(clazz);
                    if (sCount < idx.samplePerPackage) {
                        sample.add(clazz);
                        sCount++;
                    }
                }
                idx.classesBySimpleInPackage.put(pkg, bySimple);
                idx.classSamplesByPackage.put(pkg, sample);
                idx.classBloomsByPackage.put(pkg, bloomMap);
            }
            return idx;
        }

        BloomBitVector classBloom(String pkg, String clazz) {
            Map<String, BloomBitVector> m = classBloomsByPackage.get(pkg);
            if (m == null) {
                return null;
            }
            return m.get(clazz);
        }

        List<String> candidatePackagesForLibPackage(String libPkg, int maxScan) {
            LinkedHashSet<String> out = new LinkedHashSet<>();
            String leaf = packageLeaf(libPkg);
            int depth = packageDepth(libPkg);

            List<String> byLeaf = packagesByLeaf.getOrDefault(leaf, Collections.emptyList());
            for (String p : byLeaf) {
                out.add(p);
                if (out.size() >= maxScan) {
                    return new ArrayList<>(out);
                }
            }

            List<String> sameDepth = packagesByDepth.getOrDefault(depth, Collections.emptyList());
            for (String p : sameDepth) {
                out.add(p);
                if (out.size() >= maxScan) {
                    return new ArrayList<>(out);
                }
            }

            if (out.isEmpty()) {
                for (List<String> pkgs : packagesByDepth.values()) {
                    for (String p : pkgs) {
                        out.add(p);
                        if (out.size() >= maxScan) {
                            return new ArrayList<>(out);
                        }
                    }
                }
            }
            return new ArrayList<>(out);
        }

        List<String> candidateClassesForLibClass(String apkPkg, String libSimpleClass, int maxScan) {
            LinkedHashSet<String> out = new LinkedHashSet<>();
            Map<String, List<String>> bySimple = classesBySimpleInPackage.get(apkPkg);
            if (bySimple != null) {
                for (String c : bySimple.getOrDefault(libSimpleClass, Collections.emptyList())) {
                    out.add(c);
                    if (out.size() >= maxScan) {
                        return new ArrayList<>(out);
                    }
                }
            }

            List<String> sample = classSamplesByPackage.getOrDefault(apkPkg, Collections.emptyList());
            for (String c : sample) {
                out.add(c);
                if (out.size() >= maxScan) {
                    return new ArrayList<>(out);
                }
            }
            return new ArrayList<>(out);
        }

        static String packageLeaf(String pkg) {
            int i = pkg.lastIndexOf('.');
            return i >= 0 ? pkg.substring(i + 1) : pkg;
        }

        static int packageDepth(String pkg) {
            if (pkg == null || pkg.isEmpty()) {
                return 0;
            }
            int d = 1;
            for (int i = 0; i < pkg.length(); i++) {
                if (pkg.charAt(i) == '.') {
                    d++;
                }
            }
            return d;
        }
    }
}
