package ku.restaurant.security;


import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import ku.restaurant.service.CustomUserDetailsService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.authentication.*;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;


@Component
public class JwtAuthFilter extends OncePerRequestFilter {


   @Autowired
   private JwtUtil jwtUtils;


   @Autowired
   private CustomUserDetailsService userDetailsService;

   @Autowired
   private UnauthorizedEntryPointJwt unauthorizedHandler;


   @Override
   protected void doFilterInternal(
           HttpServletRequest request,
           HttpServletResponse response,
           FilterChain filterChain
   ) throws ServletException, IOException {


       final String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
       if (authHeader != null && authHeader.startsWith("Bearer ")) {
           String jwt = authHeader.substring(7);
           if (!jwtUtils.validateJwtToken(jwt)) {
               unauthorizedHandler.commence(
                       request,
                       response,
                       new BadCredentialsException("Invalid or expired JWT token")
               );
               return;
           }

           if (SecurityContextHolder.getContext().getAuthentication() == null) {
               try {
                   String username = jwtUtils.getUsernameFromToken(jwt);
                   UserDetails userDetails = userDetailsService.loadUserByUsername(username);
                   UsernamePasswordAuthenticationToken auth =
                           new UsernamePasswordAuthenticationToken(
                                   userDetails,
                                   null,
                                   userDetails.getAuthorities()
                           );
                   auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                   SecurityContextHolder.getContext().setAuthentication(auth);
               } catch (UsernameNotFoundException e) {
                   unauthorizedHandler.commence(
                           request,
                           response,
                           new BadCredentialsException("Invalid or expired JWT token", e)
                   );
                   return;
               }
           }
       }
       filterChain.doFilter(request, response);
   }
}

