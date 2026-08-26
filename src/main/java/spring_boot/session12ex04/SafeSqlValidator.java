package spring_boot.session12ex04;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class SafeSqlValidator {
    private static final Pattern DANGEROUS_KEYWORDS = Pattern.compile(
            "\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT|REVOKE|EXEC)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern DANGEROUS_COMMENTS = Pattern.compile(
            "--|/\\*|\\*/|;",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern LIMIT_PATTERN = Pattern.compile(
            "\\bLIMIT\\s+(\\d+)\\b",
            Pattern.CASE_INSENSITIVE
    );

    public static String validateAndSanitize(String rawSql) {
        if (rawSql == null) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        String sql = rawSql.trim();

        if (sql.isEmpty()) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        // QUY TẮC 1: Chỉ cho phép SELECT
        if (!sql.matches("(?i)^SELECT\\b.*")) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        // QUY TẮC 2: Chặn comment SQL và dấu ; multi-statement
        Matcher dangerousCommentMatcher = DANGEROUS_COMMENTS.matcher(sql);

        if (dangerousCommentMatcher.find()) {
            String dangerousPart = dangerousCommentMatcher.group();
            throw new SecurityException(
                    "Phát hiện từ khóa SQL nguy hiểm bị cấm: ["
                            + dangerousPart
                            + "]"
            );
        }

        // QUY TẮC 2: Chặn các SQL keyword nguy hiểm
        Matcher dangerousKeywordMatcher = DANGEROUS_KEYWORDS.matcher(sql);

        if (dangerousKeywordMatcher.find()) {
            String dangerousKeyword = dangerousKeywordMatcher.group().toUpperCase();
            throw new SecurityException(
                    "Phát hiện từ khóa SQL nguy hiểm bị cấm: ["
                            + dangerousKeyword
                            + "]"
            );
        }

        // QUY TẮC 3: Cưỡng chế LIMIT 100
        Matcher limitMatcher = LIMIT_PATTERN.matcher(sql);

        if (!limitMatcher.find()) {
            return sql + " LIMIT 100";
        }

        int limitValue = Integer.parseInt(limitMatcher.group(1));

        if (limitValue > 100) {
            StringBuilder sanitizedSql = new StringBuilder();
            sanitizedSql.append(sql.substring(0, limitMatcher.start()));
            sanitizedSql.append("LIMIT 100");
            sanitizedSql.append(sql.substring(limitMatcher.end()));
            return sanitizedSql.toString();
        }
        return sql;
    }
}
