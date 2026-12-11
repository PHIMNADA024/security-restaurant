package ku.restaurant.listener;

import ku.restaurant.service.UserService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.stereotype.Component;

import java.time.Instant;

@Component
public class AuthenticationEventListener {

	private static final Logger logger =
			LoggerFactory.getLogger(AuthenticationEventListener.class);

	private final UserService userService;

	@Autowired
	public AuthenticationEventListener(UserService userService) {
		this.userService = userService;
	}

	@EventListener
	public void onSuccess(AuthenticationSuccessEvent event) {
		Authentication authentication = event.getAuthentication();
		Object principal = authentication.getPrincipal();
		String username = principal instanceof User user
				? user.getUsername()
				: authentication.getName();
		logger.info(
				"{} with roles {} has successfully logged in at {}",
				username,
				authentication.getAuthorities(),
				Instant.now()
		);
	}

	@EventListener
	public void onFailure(AuthenticationFailureBadCredentialsEvent event) {
		Object principal = event.getAuthentication().getPrincipal();
		String username = principal instanceof String value
				? value
				: event.getAuthentication().getName();

		if (userService.userExists(username)) {
			logger.warn("Failed login attempt [incorrect PASSWORD]");
		} else {
			logger.warn("Failed login attempt [incorrect USERNAME]");
		}
	}
}
