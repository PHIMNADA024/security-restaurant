package ku.restaurant.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;

@Configuration
public class SecurityConfig {

   public static final String AUTH_COOKIE_NAME = "__Host-token";

   private UnauthorizedEntryPointJwt unauthorizedHandler;


   @Autowired
   public SecurityConfig(UnauthorizedEntryPointJwt unauthorizedHandler) {
       this.unauthorizedHandler = unauthorizedHandler;
   }


   @Bean
   public JwtAuthFilter authenticationJwtTokenFilter() {
       return new JwtAuthFilter();
   }

   @Bean
   public JwtCookieAuthFilter authenticationJwtCookieFilter() {
       return new JwtCookieAuthFilter();
   }


   @Bean
   public AuthenticationManager authenticationManager(
           AuthenticationConfiguration authenticationConfiguration
   ) throws Exception {
       return authenticationConfiguration.getAuthenticationManager();
   }

	@Bean
	public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		http
				.cors(Customizer.withDefaults())
				.csrf(csrf -> csrf.disable())
				.sessionManagement(sessionMnt -> sessionMnt
						.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.exceptionHandling(exceptionHandling -> exceptionHandling
						.authenticationEntryPoint(unauthorizedHandler))
				.authorizeHttpRequests(authorizeRequests -> authorizeRequests
						.requestMatchers("/api/auth/**").permitAll()
						// Role-based endpoints
						.requestMatchers(HttpMethod.GET, "/api/restaurants/**").hasAnyAuthority("ROLE_USER", "ROLE_ADMIN")
						.requestMatchers(HttpMethod.POST, "/api/restaurants").hasAnyAuthority("ROLE_ADMIN")
						.requestMatchers(HttpMethod.PUT, "/api/restaurants").hasAnyAuthority("ROLE_ADMIN")
						.requestMatchers(HttpMethod.DELETE, "/api/restaurants").hasAnyAuthority("ROLE_ADMIN")
						.requestMatchers("/admin/**").hasAuthority("ROLE_ADMIN")
						.anyRequest().authenticated());
		http.addFilterBefore(authenticationJwtCookieFilter(), UsernamePasswordAuthenticationFilter.class);

		return http.build();
	}

	@Bean
	public PasswordEncoder passwordEncoder() {
		return new BCryptPasswordEncoder();
	}

	@Bean
	public WebSecurityCustomizer webSecurityCustomizer() {
		return (web) -> web.ignoring()
				.requestMatchers("/h2-console/**");
	}
}