import java.io.InputStream;
import java.io.ObjectInputStream;
import javax.servlet.http.HttpServletRequest;

public class JavaSessionRestore {
    public Object restore(HttpServletRequest req) throws Exception {
        InputStream body = req.getInputStream();
        try (ObjectInputStream in = new ObjectInputStream(body)) {
            Object state = in.readObject();
            return state;
        }
    }
}
