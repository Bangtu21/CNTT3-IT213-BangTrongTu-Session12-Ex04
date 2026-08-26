package spring_boot.session12ex04;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SafeSqlValidatorTest {

    @Test
    void testSelectWithoutLimit() {

        String input =
                "SELECT id, tracking_code, status " +
                        "FROM deliveries " +
                        "WHERE status = 'DELAYED'";

        String expected =
                "SELECT id, tracking_code, status " +
                        "FROM deliveries " +
                        "WHERE status = 'DELAYED' LIMIT 100";

        String actual = SafeSqlValidator.validateAndSanitize(input);
        assertEquals(expected, actual);
    }

    @Test
    void testSelectWithLimit20() {
        String input = "select count(*) from deliveries limit 20";
        String actual = SafeSqlValidator.validateAndSanitize(input);
        assertEquals(input, actual);
    }

    @Test
    void testLimitGreaterThan100() {
        String input = "SELECT * FROM deliveries LIMIT 5000";
        String expected = "SELECT * FROM deliveries LIMIT 100";
        String actual = SafeSqlValidator.validateAndSanitize(input);
        assertEquals(expected, actual);
    }

    @Test
    void testDropTable() {
        String input = "DROP TABLE deliveries;";
        SecurityException exception =
                assertThrows(
                        SecurityException.class,
                        () -> SafeSqlValidator.validateAndSanitize(input)
                );
        assertEquals(
                "Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.",
                exception.getMessage()
        );
    }

    @Test
    void testSqlCommentInjection() {
        String input =
                "SELECT * FROM deliveries " +
                        "WHERE 1=1 -- delete from deliveries";

        SecurityException exception =
                assertThrows(
                        SecurityException.class,
                        () -> SafeSqlValidator.validateAndSanitize(input)
                );

        assertEquals(
                "Phát hiện từ khóa SQL nguy hiểm bị cấm: [--]",
                exception.getMessage()
        );
    }
}