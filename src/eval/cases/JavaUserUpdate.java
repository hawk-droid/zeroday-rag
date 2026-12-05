import org.springframework.web.bind.annotation.*;

@RestController
public class ProfileController {
    private final UserRepository users;

    public ProfileController(UserRepository users) { this.users = users; }

    @PutMapping("/profile")
    public User update(@RequestBody User incoming, java.security.Principal me) {
        User current = users.findByUsername(me.getName());
        incoming.setId(current.getId());
        return users.save(incoming);
    }
}
