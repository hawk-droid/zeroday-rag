import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class BackupServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String db = req.getParameter("database");
        String[] cmd = {"/bin/sh", "-c", "pg_dump " + db + " > /backups/" + db + ".sql"};
        Process p = Runtime.getRuntime().exec(cmd);
        resp.getWriter().println("exit=" + p.waitFor());
    }
}
