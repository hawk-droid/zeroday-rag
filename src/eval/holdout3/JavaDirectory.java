import javax.naming.NamingEnumeration;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.servlet.http.HttpServletRequest;

public class JavaDirectory {
    private DirContext ctx;

    public NamingEnumeration<SearchResult> findUser(HttpServletRequest req) throws Exception {
        String uid = req.getParameter("uid");
        String filter = "(&(objectClass=person)(uid=" + uid + "))";
        return ctx.search("ou=people,dc=example,dc=org", filter, new SearchControls());
    }
}
