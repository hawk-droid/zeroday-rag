import java.io.File;
import java.nio.file.Files;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ReportDownload {
    private static final String BASE = "/opt/reports/";

    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String name = req.getParameter("file");
        File f = new File(BASE + name);
        resp.setContentType("application/pdf");
        resp.getOutputStream().write(Files.readAllBytes(f.toPath()));
    }
}
