package secureview.llm;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 외부 API(무료 Groq 등)로 정확도와 속도를 잰다. 키는 환경 변수 SR_LLM_BASE_URL, SR_LLM_MODEL, SR_LLM_API_KEY.
 *
 * owasp: OWASP Benchmark 4종류(SQL·명령어·경로·XSS)에서 진짜와 안전을 같은 수로 골라 PR 검토와 같은 순서
 * (상수 판정 → VerdictBatch)로 판정한다. 무료 한도(429)에 걸리면 알려 준 시간만큼 기다렸다 다시 보낸다.
 * 결과는 테스트 한 건마다 jsonl에 한 줄씩 붙이고, 다시 실행하면 이미 잰 테스트는 건너뛴다(하루 한도를 넘는 표본용).
 * 설명과 수정 방향은 만들지 않는다. 판정 정확도에 영향이 없고 토큰만 쓴다.
 *
 * large: 500줄 파일 하나를 PR 헝크 검토(/internal/review-hunk와 같은 코드, 예산 45초)로 반복 검토한다.
 * 한도에 걸려도 기다리지 않는다. 실제 PR 검토와 같게 재기 위해서다.
 *
 * 사용: ./mvnw -q test-compile exec:java -Dexec.classpathScope=test -Dexec.mainClass=secureview.llm.ApiBench
 *       -Dexec.args="owasp BenchmarkJava폴더 경고CSV폴더 결과.jsonl 종류별개수 제한분"
 *       -Dexec.args="large examples/Large500.java 반복횟수"
 *
 * 비교 실험 (owasp 504건 중 분류마다 진짜 30·안전 30, 240건):
 * solo: 정적 분석 경고 없이 파일 전체만 LLM에 주고 4종류 취약점을 찾게 한다 (LLM 단독).
 * norule: 경고는 주되 상수 판정을 끈다. 상수 판정이 쓰인 테스트만 다시 재고 나머지는 owasp 결과를 그대로 쓴다.
 * compare: 세 결과를 같은 240건으로 모아 표로 만든다 (API를 부르지 않음).
 *       -Dexec.args="solo|norule BenchmarkJava폴더 경고CSV폴더 결과폴더 제한분"
 *       -Dexec.args="compare 경고CSV폴더 결과폴더 모델"
 */
public final class ApiBench {

    /** OWASP 분류 → CWE. 경고 CSV(warnings-분류.csv)는 docs/benchmark-constant.mjs가 FindSecBugs 결과로 만든다. */
    static final Map<String, Integer> CATEGORIES = new LinkedHashMap<>();

    static {
        CATEGORIES.put("sqli", 89);
        CATEGORIES.put("cmdi", 78);
        CATEGORIES.put("pathtraver", 22);
        CATEGORIES.put("xss", 79);
    }

    record Sample(String test, String category, boolean real, List<Integer> lines) {
    }

    /** 한도 때문에 제한 시간 안에 끝낼 수 없을 때. LlmException이 아니어야 StructuredLlm이 재요청하지 않는다. */
    static final class Stop extends RuntimeException {
        Stop(String message) {
            super(message);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args[0].equals("compare")) {
            Path dir = Path.of(args[2]);
            String slug = args[3].replace('/', '-');
            String table = compare(subset(Path.of(args[1])), read(dir.resolve("owasp-" + slug + ".jsonl")),
                    read(dir.resolve("norule-" + slug + ".jsonl")), read(dir.resolve("solo-" + slug + ".jsonl")), args[3]);
            System.out.println(table);
            Files.writeString(dir.resolve("compare-" + slug + ".md"), table, StandardCharsets.UTF_8);
            return;
        }
        OpenAiCompatibleClient client = new OpenAiCompatibleClient(env("SR_LLM_BASE_URL"), System.getenv("SR_LLM_API_KEY"),
                env("SR_LLM_MODEL"), Duration.ofMinutes(2));
        switch (args[0]) {
            case "owasp" -> owasp(client, Path.of(args[1]), Path.of(args[2]), Path.of(args[3]),
                    Integer.parseInt(args[4]), Integer.parseInt(args[5]));
            case "large" -> large(client, Path.of(args[1]), Integer.parseInt(args[2]));
            case "solo", "norule" -> subsetRun(args[0], client, Path.of(args[1]), Path.of(args[2]), Path.of(args[3]),
                    Integer.parseInt(args[4]));
            default -> throw new IllegalArgumentException("owasp 또는 large");
        }
    }

    private static String env(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + "을 설정하세요.");
        }
        return value;
    }

    // ---------- owasp ----------

    static void owasp(OpenAiCompatibleClient client, Path benchDir, Path csvDir, Path out, int perCategory, int minutes)
            throws IOException {
        long deadline = System.currentTimeMillis() + minutes * 60_000L;
        WaitOnLimit llm = new WaitOnLimit(client, deadline);
        VerdictBatch batch = new VerdictBatch(new VerdictService(llm));
        ContextExtractor extractor = new ContextExtractor();
        Path code = benchDir.resolve("src/main/java/org/owasp/benchmark/testcode");

        Files.createDirectories(out.toAbsolutePath().getParent());
        Set<String> done = new HashSet<>();
        for (JsonNode r : read(out)) {
            done.add(r.path("test").asText());
        }
        List<Sample> samples = sample(csvDir, perCategory);
        System.out.printf("표본 %d건, 이미 잰 것 %d건, 제한 %d분%n", samples.size(), done.size(), minutes);

        int measured = 0;
        for (Sample s : samples) {
            if (done.contains(s.test())) {
                continue;
            }
            if (System.currentTimeMillis() > deadline) {
                System.out.println("제한 시간이 지나 멈춤. 다음 실행에서 이어서 잰다.");
                break;
            }
            Map<String, Object> record;
            try {
                record = judge(s, Files.readString(code.resolve(s.test() + ".java")), batch, extractor, client, llm, true);
            } catch (Stop e) {
                System.out.println("멈춤: " + e.getMessage());
                break;
            } catch (LlmException e) {
                Throwable stop = e.getCause();
                if (stop instanceof Stop) {
                    System.out.println("멈춤: " + stop.getMessage());
                    break;
                }
                throw e;
            }
            Files.writeString(out, StructuredLlm.MAPPER.writeValueAsString(record) + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            measured++;
            System.out.printf("%d/%d %s %s %s → 경고 %s건, 상수 %s, 진짜 %s, 오탐 %s, 판정 못 함 %s, %s초, %s토큰%n",
                    done.size() + measured, samples.size(), s.test(), s.category(), s.real() ? "진짜" : "안전",
                    record.get("warnings"), record.get("constant"), record.get("tp"), record.get("fp"),
                    record.get("undecided"), record.get("sec"), record.get("tokens"));
        }
        String summary = summary(read(out), client.model(), samples.size());
        System.out.println(summary);
        Files.writeString(Path.of(out.toString().replaceAll("\\.jsonl$", "") + ".md"), summary, StandardCharsets.UTF_8);
    }

    /** 분류마다 진짜 half, 안전 half를 테스트 번호 전체에 고르게 뽑는다(앞 번호에 몰리지 않게). 분류를 번갈아 놓아 중간에 멈춰도 고르게 남는다. */
    static List<Sample> sample(Path csvDir, int perCategory) throws IOException {
        int half = perCategory / 2;
        List<List<Sample>> byCategory = new ArrayList<>();
        for (String category : CATEGORIES.keySet()) {
            Map<String, List<Integer>> lines = new TreeMap<>();
            Map<String, Boolean> real = new TreeMap<>();
            for (String row : Files.readAllLines(csvDir.resolve("warnings-" + category + ".csv"))) {
                String[] c = row.trim().split(",");
                if (c.length < 3) {
                    continue;
                }
                lines.computeIfAbsent(c[0], k -> new ArrayList<>()).add(Integer.parseInt(c[1]));
                real.put(c[0], Boolean.parseBoolean(c[2]));
            }
            List<Sample> reals = new ArrayList<>();
            List<Sample> safes = new ArrayList<>();
            lines.forEach((test, ls) -> (real.get(test) ? reals : safes).add(new Sample(test, category, real.get(test), ls)));
            List<Sample> picked = new ArrayList<>();
            List<Sample> r = spread(reals, half);
            List<Sample> f = spread(safes, half);
            for (int i = 0; i < Math.max(r.size(), f.size()); i++) {
                if (i < r.size()) {
                    picked.add(r.get(i));
                }
                if (i < f.size()) {
                    picked.add(f.get(i));
                }
            }
            byCategory.add(picked);
        }
        List<Sample> all = new ArrayList<>();
        int longest = byCategory.stream().mapToInt(List::size).max().orElse(0);
        for (int i = 0; i < longest; i++) {
            for (List<Sample> list : byCategory) {
                if (i < list.size()) {
                    all.add(list.get(i));
                }
            }
        }
        return all;
    }

    static <T> List<T> spread(List<T> items, int n) {
        if (items.size() <= n) {
            return items;
        }
        List<T> picked = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            picked.add(items.get((int) ((long) i * items.size() / n)));
        }
        return picked;
    }

    /** PR 검토(HunkReviewService)와 같은 순서: 상수면 LLM 없이 오탐, 나머지는 VerdictBatch. 시간 제한은 두지 않는다. */
    static Map<String, Object> judge(Sample s, String source, VerdictBatch batch, ContextExtractor extractor,
                                     OpenAiCompatibleClient client, WaitOnLimit llm, boolean useConstant) {
        int cwe = CATEGORIES.get(s.category());
        List<VerdictBatch.Item> items = new ArrayList<>();
        int constant = 0;
        for (int line : s.lines()) {
            if (useConstant && ConstantArgs.isConstant(source, line, cwe)) {
                constant++;
            } else {
                Finding f = new Finding(s.test() + ":" + line, s.test() + ".java", line, line, "bench", cwe, "HIGH", "",
                        List.of("FindSecBugs"));
                items.add(new VerdictBatch.Item(f, extractor.extract(f, source)));
            }
        }
        long started = System.nanoTime();
        long slept = llm.sleptMillis();
        long tokens = client.tokensUsed();
        Map<String, Verdict> verdicts = items.isEmpty() ? Map.of() : batch.judgeAll(items, Duration.ofHours(12));
        double sec = Math.round(((System.nanoTime() - started) / 1e6 - (llm.sleptMillis() - slept)) / 100.0) / 10.0;

        int tp = 0;
        int fp = constant;
        int undecided = 0;
        for (Verdict v : verdicts.values()) {
            if (v.reason() != null && v.reason().contains("연결하지 못해")) {
                throw new Stop("LLM API에 연결하지 못함");
            }
            switch (v.result()) {
                case TRUE_POSITIVE -> tp++;
                case LIKELY_FALSE_POSITIVE -> fp++;
                case UNDETERMINED -> undecided++;
            }
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("test", s.test());
        r.put("category", s.category());
        r.put("cwe", cwe);
        r.put("real", s.real());
        r.put("warnings", s.lines().size());
        r.put("constant", constant);
        r.put("tp", tp);
        r.put("fp", fp);
        r.put("undecided", undecided);
        r.put("filtered", fp == s.lines().size()); // 경고가 모두 오탐 추정일 때만 테스트를 걸러진 것으로 센다
        r.put("sec", sec);
        r.put("tokens", client.tokensUsed() - tokens);
        r.put("model", client.model());
        return r;
    }

    static List<JsonNode> read(Path out) throws IOException {
        List<JsonNode> records = new ArrayList<>();
        if (Files.exists(out)) {
            for (String line : Files.readAllLines(out, StandardCharsets.UTF_8)) {
                if (!line.isBlank()) {
                    records.add(StructuredLlm.MAPPER.readTree(line));
                }
            }
        }
        return records;
    }

    /** 오탐 감소 = 안전 테스트 중 걸러진 비율, 재현율 = 진짜 테스트 중 남은 비율 (테스트 단위, 기존 측정과 같은 기준). */
    static String summary(List<JsonNode> records, String model, int planned) {
        StringBuilder b = new StringBuilder("## OWASP Benchmark 판정 (" + model + ")\n\n")
                .append("잰 테스트 ").append(records.size()).append(" / ").append(planned).append("건\n\n")
                .append("| 분류 | 오탐 감소 (안전 중 걸러짐) | 재현율 (진짜 중 남음) | LLM 없이 상수 처리 | 판정 못 한 경고 | LLM 쓴 테스트당 토큰 | LLM 쓴 테스트당 초 |\n")
                .append("|---|---|---|---|---|---|---|\n");
        List<String> rows = new ArrayList<>(CATEGORIES.keySet());
        rows.add("전체");
        for (String category : rows) {
            List<JsonNode> rs = records.stream()
                    .filter(r -> category.equals("전체") || category.equals(r.path("category").asText())).toList();
            long safes = rs.stream().filter(r -> !r.path("real").asBoolean()).count();
            long filtered = rs.stream().filter(r -> !r.path("real").asBoolean() && r.path("filtered").asBoolean()).count();
            long reals = rs.stream().filter(r -> r.path("real").asBoolean()).count();
            long kept = rs.stream().filter(r -> r.path("real").asBoolean() && !r.path("filtered").asBoolean()).count();
            long constant = rs.stream().filter(r -> r.path("constant").asInt() == r.path("warnings").asInt()).count();
            long undecided = rs.stream().mapToLong(r -> r.path("undecided").asLong()).sum();
            long warnings = rs.stream().mapToLong(r -> r.path("warnings").asLong()).sum();
            List<JsonNode> used = rs.stream().filter(r -> r.path("tokens").asLong() > 0).toList();
            long tokens = used.isEmpty() ? 0 : used.stream().mapToLong(r -> r.path("tokens").asLong()).sum() / used.size();
            double sec = used.isEmpty() ? 0 : used.stream().mapToDouble(r -> r.path("sec").asDouble()).sum() / used.size();
            b.append("| ").append(category)
                    .append(" | ").append(ratio(filtered, safes))
                    .append(" | ").append(ratio(kept, reals))
                    .append(" | ").append(constant).append("건")
                    .append(" | ").append(undecided).append(" / ").append(warnings)
                    .append(" | ").append(tokens)
                    .append(" | ").append(String.format("%.1f", sec)).append(" |\n");
        }
        return b.toString();
    }

    private static String ratio(long a, long b) {
        return b == 0 ? "-" : String.format("%d/%d (%.1f%%)", a, b, 100.0 * a / b);
    }

    /**
     * 429(무료 한도)와 일시적인 5xx를 기다렸다 다시 보낸다. 기다린 시간은 처리 시간에서 뺀다.
     * 제품의 StructuredLlm도 429를 기다리지만 1분 넘는 대기(하루 한도)는 포기한다. 측정은 제한 시간까지 기다린다.
     */
    static final class WaitOnLimit implements LlmClient {

        private static final Pattern STATUS = Pattern.compile("응답 코드 (\\d{3})");

        private final LlmClient client;
        private final long deadline;
        private long slept;

        WaitOnLimit(LlmClient client, long deadline) {
            this.client = client;
            this.deadline = deadline;
        }

        long sleptMillis() {
            return slept;
        }

        @Override
        public String generateJson(String prompt) {
            return retry(() -> client.generateJson(prompt));
        }

        @Override
        public String generateJson(String prompt, JsonNode schema) {
            return retry(() -> client.generateJson(prompt, schema));
        }

        private String retry(Supplier<String> call) {
            int serverErrors = 0;
            while (true) {
                try {
                    return call.get();
                } catch (LlmUnavailableException e) {
                    throw e;
                } catch (LlmException e) {
                    Matcher status = STATUS.matcher(String.valueOf(e.getMessage()));
                    int code = status.find() ? Integer.parseInt(status.group(1)) : 0;
                    long wait;
                    String why;
                    if (e instanceof LlmRateLimitException limit) {
                        wait = limit.waitMillis();
                        why = limit.getMessage();
                    } else if (code >= 500 && serverErrors++ < 3) {
                        wait = 10_000;
                        why = "서버 오류 " + code;
                    } else {
                        throw e;
                    }
                    if (System.currentTimeMillis() + wait > deadline) {
                        throw new Stop(why + ": " + wait / 1000 + "초를 기다리면 제한 시간을 넘음");
                    }
                    System.out.printf("  [%s] %.1f초 기다림%n", why, wait / 1000.0);
                    try {
                        Thread.sleep(wait);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw new Stop("중단됨");
                    }
                    slept += wait;
                }
            }
        }
    }

    // ---------- 비교 실험: solo, norule, compare ----------

    /** owasp 표본(분류마다 진짜 63·안전 63)에서 분류마다 진짜 30·안전 30을 고르게 고른다. 이미 잰 owasp 결과와 같은 테스트다. */
    static List<Sample> subset(Path csvDir) throws IOException {
        List<Sample> all = sample(csvDir, 126);
        List<List<Sample>> groups = new ArrayList<>();
        for (String category : CATEGORIES.keySet()) {
            for (boolean real : new boolean[]{true, false}) {
                groups.add(spread(all.stream().filter(s -> s.category().equals(category) && s.real() == real).toList(), 30));
            }
        }
        // 분류와 진짜·안전을 번갈아 놓아, 한도 때문에 중간에 멈춰도 고르게 남는다
        List<Sample> picked = new ArrayList<>();
        for (int i = 0; i < 30; i++) {
            for (List<Sample> g : groups) {
                if (i < g.size()) {
                    picked.add(g.get(i));
                }
            }
        }
        return picked;
    }

    static final String SOLO_PROMPT = """
            너는 Java 보안 코드 리뷰어다. 아래 파일에서 다음 네 종류의 취약점만 찾는다.
            - SQL 삽입 (CWE-89)
            - OS 명령어 삽입 (CWE-78)
            - 경로 조작 (CWE-22)
            - XSS (CWE-79)
            공격자가 바꿀 수 있는 입력이 실제로 위험한 호출까지 도달할 때만 보고한다.
            코드 앞의 숫자는 원본 줄 번호다. 없으면 findings를 빈 배열로 둔다.

            <<<CODE
            %s
            CODE>>>
            """;

    static final JsonNode SOLO_SCHEMA;

    static {
        try {
            SOLO_SCHEMA = StructuredLlm.MAPPER.readTree("""
                    {"type":"object","properties":{"findings":{"type":"array","items":{"type":"object","properties":{
                    "cwe":{"type":"integer","enum":[89,78,22,79]},"line":{"type":"integer"},"reason":{"type":"string"}},
                    "required":["cwe","line","reason"],"additionalProperties":false}}},
                    "required":["findings"],"additionalProperties":false}""");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static void subsetRun(String mode, OpenAiCompatibleClient client, Path benchDir, Path csvDir, Path resultDir, int minutes)
            throws IOException {
        long deadline = System.currentTimeMillis() + minutes * 60_000L;
        WaitOnLimit llm = new WaitOnLimit(client, deadline);
        VerdictBatch batch = new VerdictBatch(new VerdictService(llm));
        ContextExtractor extractor = new ContextExtractor();
        Path code = benchDir.resolve("src/main/java/org/owasp/benchmark/testcode");
        String slug = client.model().replace('/', '-');
        Path out = resultDir.resolve(mode + "-" + slug + ".jsonl");

        List<Sample> targets = subset(csvDir);
        if (mode.equals("norule")) {
            // 상수 판정을 쓴 테스트만 결과가 달라진다. 나머지는 판정 순서가 owasp와 똑같다.
            Set<String> usedConstant = new HashSet<>();
            for (JsonNode r : read(resultDir.resolve("owasp-" + slug + ".jsonl"))) {
                if (r.path("constant").asInt() > 0) {
                    usedConstant.add(r.path("test").asText());
                }
            }
            targets = targets.stream().filter(s -> usedConstant.contains(s.test())).toList();
        }
        Set<String> done = new HashSet<>();
        for (JsonNode r : read(out)) {
            done.add(r.path("test").asText());
        }
        System.out.printf("%s: 대상 %d건, 이미 잰 것 %d건, 제한 %d분%n", mode, targets.size(), done.size(), minutes);

        int measured = 0;
        for (Sample s : targets) {
            if (done.contains(s.test())) {
                continue;
            }
            if (System.currentTimeMillis() > deadline) {
                System.out.println("제한 시간이 지나 멈춤. 다음 실행에서 이어서 잰다.");
                break;
            }
            String source = Files.readString(code.resolve(s.test() + ".java"));
            Map<String, Object> record;
            try {
                record = mode.equals("solo") ? solo(s, source, client, llm)
                        : judge(s, source, batch, extractor, client, llm, false);
            } catch (Stop e) {
                System.out.println("멈춤: " + e.getMessage());
                break;
            } catch (LlmException e) {
                if (e.getCause() instanceof Stop stop) {
                    System.out.println("멈춤: " + stop.getMessage());
                    break;
                }
                throw e;
            }
            Files.writeString(out, StructuredLlm.MAPPER.writeValueAsString(record) + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            measured++;
            System.out.printf("%d/%d %s %s %s → %s%n", done.size() + measured, targets.size(), s.test(), s.category(),
                    s.real() ? "진짜" : "안전", record);
        }
    }

    /** 경고 없이 파일 전체를 주고 찾게 한다. 해당 분류(CWE)를 보고하면 "찾음". 형식이 틀린 응답은 error로 남긴다. */
    static Map<String, Object> solo(Sample s, String source, OpenAiCompatibleClient client, WaitOnLimit llm) {
        int cwe = CATEGORIES.get(s.category());
        List<String> lines = source.lines().toList();
        StringBuilder numbered = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            numbered.append(i + 1).append("| ").append(lines.get(i)).append('\n');
        }
        long started = System.nanoTime();
        long slept = llm.sleptMillis();
        long tokens = client.tokensUsed();
        List<Integer> cwes = new ArrayList<>();
        List<Integer> found = new ArrayList<>();
        String error = null;
        try {
            JsonNode json = StructuredLlm.MAPPER.readTree(llm.generateJson(SOLO_PROMPT.formatted(numbered), SOLO_SCHEMA));
            for (JsonNode f : json.path("findings")) {
                cwes.add(f.path("cwe").asInt());
                found.add(f.path("line").asInt());
            }
        } catch (IOException e) {
            error = "JSON 형식 오류";
        }
        double sec = Math.round(((System.nanoTime() - started) / 1e6 - (llm.sleptMillis() - slept)) / 100.0) / 10.0;
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("test", s.test());
        r.put("category", s.category());
        r.put("cwe", cwe);
        r.put("real", s.real());
        r.put("warningLines", s.lines());
        r.put("foundCwes", cwes);
        r.put("foundLines", found);
        r.put("hit", cwes.contains(cwe));
        r.put("error", error);
        r.put("sec", sec);
        r.put("tokens", client.tokensUsed() - tokens);
        r.put("model", client.model());
        return r;
    }

    /**
     * 같은 240건에서 세 방식을 비교한다. 채점은 테스트 단위이고 기존 측정과 같다.
     * 우리 도구·규칙 없음: 경고가 모두 오탐 추정이면 "걸러짐". LLM 단독: 해당 CWE를 보고하지 않으면 "걸러짐".
     */
    static String compare(List<Sample> subset, List<JsonNode> tool, List<JsonNode> norule, List<JsonNode> solo, String model) {
        Map<String, JsonNode> toolBy = byTest(tool);
        Map<String, JsonNode> noruleBy = new LinkedHashMap<>(toolBy);
        noruleBy.putAll(byTest(norule));
        Map<String, JsonNode> soloBy = byTest(solo);
        Set<String> constantTests = new HashSet<>();
        toolBy.forEach((k, v) -> {
            if (v.path("constant").asInt() > 0) {
                constantTests.add(k);
            }
        });
        int needNorule = (int) subset.stream().filter(s -> constantTests.contains(s.test())).count();
        long soloMeasured = count(subset, soloBy);
        // 측정 중에는 세 방식을 같은 테스트로 비교하도록 LLM 단독이 잰 테스트만 쓴다
        List<Sample> all = subset;
        if (!soloBy.isEmpty()) {
            subset = subset.stream().filter(s -> soloBy.containsKey(s.test())).toList();
        }

        StringBuilder b = new StringBuilder("## 같은 240건 비교 (" + model + ", OWASP Benchmark, 분류마다 진짜 30·안전 30)\n\n")
                .append("잰 건수: 우리 도구 ").append(count(subset, toolBy)).append("/240, 규칙 없음 ")
                .append(byTest(norule).size()).append("/").append(needNorule).append(" (나머지는 우리 도구와 같은 판정 순서), LLM 단독 ")
                .append(soloMeasured).append("/240. 아래 표는 LLM 단독이 잰 ").append(subset.size())
                .append("건만 비교 (전체 ").append(all.size()).append("건)\n\n")
                .append("| 방식 | 오탐 감소 (안전 중 걸러짐) | 재현율 (진짜 중 남음) | 정확도 | LLM 호출한 테스트 | 테스트당 평균 초 | 총 토큰 |\n")
                .append("|---|---|---|---|---|---|---|\n");
        row(b, "우리 도구 (정적 분석 + 상수 규칙 + LLM)", subset, toolBy, false);
        row(b, "규칙 없음 (정적 분석 + LLM)", subset, noruleBy, false);
        row(b, "LLM 단독 (코드만)", subset, soloBy, true);
        b.append("\n### 분류별 (오탐 감소 / 재현율)\n\n| 분류 | 우리 도구 | 규칙 없음 | LLM 단독 |\n|---|---|---|---|\n");
        for (String category : CATEGORIES.keySet()) {
            List<Sample> part = subset.stream().filter(s -> s.category().equals(category)).toList();
            b.append("| ").append(category)
                    .append(" | ").append(cell(part, toolBy, false))
                    .append(" | ").append(cell(part, noruleBy, false))
                    .append(" | ").append(cell(part, soloBy, true)).append(" |\n");
        }
        long soloErrors = soloBy.values().stream().filter(r -> !r.path("error").isNull() && !r.path("error").isMissingNode()).count();
        long otherCwe = subset.stream().map(s -> soloBy.get(s.test())).filter(r -> r != null && !r.path("real").asBoolean()
                && !r.path("hit").asBoolean() && r.path("foundCwes").size() > 0).count();
        b.append("\n- LLM 단독 응답 형식 오류 ").append(soloErrors).append("건 (걸러짐으로 셈)\n")
                .append("- LLM 단독이 안전 테스트에서 다른 분류의 취약점을 보고한 경우 ").append(otherCwe).append("건 (해당 분류 기준으로는 걸러짐)\n");
        return b.toString();
    }

    private static Map<String, JsonNode> byTest(List<JsonNode> records) {
        Map<String, JsonNode> m = new LinkedHashMap<>();
        for (JsonNode r : records) {
            m.put(r.path("test").asText(), r);
        }
        return m;
    }

    private static long count(List<Sample> subset, Map<String, JsonNode> by) {
        return subset.stream().filter(s -> by.containsKey(s.test())).count();
    }

    private static boolean flagged(JsonNode r, boolean solo) {
        return solo ? r.path("hit").asBoolean() : !r.path("filtered").asBoolean();
    }

    private static void row(StringBuilder b, String name, List<Sample> subset, Map<String, JsonNode> by, boolean solo) {
        List<JsonNode> rs = subset.stream().map(s -> by.get(s.test())).filter(r -> r != null).toList();
        long safes = rs.stream().filter(r -> !r.path("real").asBoolean()).count();
        long filtered = rs.stream().filter(r -> !r.path("real").asBoolean() && !flagged(r, solo)).count();
        long reals = rs.stream().filter(r -> r.path("real").asBoolean()).count();
        long kept = rs.stream().filter(r -> r.path("real").asBoolean() && flagged(r, solo)).count();
        long llmCalls = rs.stream().filter(r -> r.path("tokens").asLong() > 0).count();
        double sec = rs.isEmpty() ? 0 : rs.stream().mapToDouble(r -> r.path("sec").asDouble()).sum() / rs.size();
        long tokens = rs.stream().mapToLong(r -> r.path("tokens").asLong()).sum();
        b.append("| ").append(name)
                .append(" | ").append(ratio(filtered, safes))
                .append(" | ").append(ratio(kept, reals))
                .append(" | ").append(ratio(filtered + kept, safes + reals))
                .append(" | ").append(llmCalls).append("/").append(rs.size())
                .append(" | ").append(String.format("%.1f", sec))
                .append(" | ").append(tokens).append(" |\n");
    }

    private static String cell(List<Sample> part, Map<String, JsonNode> by, boolean solo) {
        List<JsonNode> rs = part.stream().map(s -> by.get(s.test())).filter(r -> r != null).toList();
        long safes = rs.stream().filter(r -> !r.path("real").asBoolean()).count();
        long filtered = rs.stream().filter(r -> !r.path("real").asBoolean() && !flagged(r, solo)).count();
        long reals = rs.stream().filter(r -> r.path("real").asBoolean()).count();
        long kept = rs.stream().filter(r -> r.path("real").asBoolean() && flagged(r, solo)).count();
        return filtered + "/" + safes + " / " + kept + "/" + reals;
    }

    // ---------- large ----------

    /** 500줄 파일의 "// warning" 줄마다 경고를 만들어 PR 헝크 검토와 같은 코드로 검토한다. 실행 사이에 1분 쉬어 분당 한도를 비운다. */
    static void large(OpenAiCompatibleClient client, Path file, int runs) throws Exception {
        String source = Files.readString(file);
        List<String> lines = source.lines().toList();
        List<AnalysisFinding> findings = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).contains("// warning")) {
                findings.add(new AnalysisFinding("bench", "F-" + (i + 1), "JAVA", "CWE-89", "SQL 인젝션", "HIGH",
                        "FindSecBugs", "SQL_INJECTION_JDBC", "", i + 1, file.getFileName().toString()));
            }
        }
        HunkReviewRequest request = new HunkReviewRequest("bench",
                new HunkReviewRequest.Hunk("large", file.getFileName().toString(), "java", "base", "head", 1, lines.size(), "",
                        List.of()),
                source, findings, (int) HunkReviewService.MAX_BUDGET.toSeconds());
        HunkReviewService service = new HunkReviewService(client, client.model(), HunkReviewService.MAX_BUDGET);
        System.out.printf("%s: %d줄, 경고 %d건, 예산 %d초, 모델 %s%n", file.getFileName(), lines.size(), findings.size(),
                HunkReviewService.MAX_BUDGET.toSeconds(), client.model());
        List<Long> times = new ArrayList<>();
        for (int run = 1; run <= runs; run++) {
            if (run > 1) {
                Thread.sleep(61_000);
            }
            long tokens = client.tokensUsed();
            long started = System.nanoTime();
            HunkReviewResponse response = service.review(request);
            long ms = (System.nanoTime() - started) / 1_000_000;
            times.add(ms);
            StringBuilder verdicts = new StringBuilder();
            int explained = 0;
            int suggested = 0;
            for (HunkReviewResponse.Finding f : response.findings()) {
                verdicts.append(f.line()).append('=').append(f.verdict()).append(' ');
                if ("TRUE_POSITIVE".equals(f.verdict()) && f.explanation() != null && !f.explanation().isBlank()) {
                    explained++;
                }
                if (f.suggestion() != null) {
                    suggested++;
                }
            }
            System.out.printf("%d회: %d ms, %d토큰, 설명 %d, 수정 방향 %d | %s%n", run, ms, client.tokensUsed() - tokens,
                    explained, suggested, verdicts.toString().trim());
        }
        times.sort(Long::compare);
        System.out.printf("중앙값 %d ms, 최소 %d ms, 최대 %d ms%n", times.get(times.size() / 2), times.get(0),
                times.get(times.size() - 1));
    }
}
