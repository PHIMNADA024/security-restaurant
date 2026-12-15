package ku.restaurant.security;


import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;


@Component
public class JwtUtil {


   @Value("${jwt.secret}")
   private String jwtSecret;


   @Value("${jwt.expiration}")
   private int jwtExpirationMs;


   private SecretKey key;

   private final Map<String, String> tokenStore = new ConcurrentHashMap<>();

   // Initializes the key after the class is instantiated and 
   // the jwtSecret is injected, preventing the repeated creation
   // of the key and enhancing performance
   @PostConstruct
   public void init() {
       this.key = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
   }
   // Generate JWT token
   public String generateToken(String username) {
       String token = Jwts.builder()
               .subject(username)
               .issuedAt(new Date())
               .expiration(new Date(System.currentTimeMillis() + jwtExpirationMs))
               .signWith(key, Jwts.SIG.HS256)
               .compact();
       tokenStore.put(token, username);
       return token;
   }
   // Get username from JWT token
   public String getUsernameFromToken(String token) {
       return parseClaims(token).getSubject();
   }
   // Validate JWT token
   public boolean validateJwtToken(String token) {
       parseClaims(token);
       return true;
   }

   private Claims parseClaims(String token) {
       try {
           return Jwts.parser()
                   .verifyWith(key).build()
                   .parseSignedClaims(token)
                   .getPayload();
       } catch (JwtException | IllegalArgumentException e) {
           throw new BadCredentialsException("Invalid or expired JWT token", e);
       }
   }

   public void invalidateToken(String token) {
      tokenStore.remove(token);
   }
}
