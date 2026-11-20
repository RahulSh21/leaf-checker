package nixi.leafchecker.service;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(LintProperties.class)
public class LintServiceApplication {
    public static void main(String[] args) {
        SpringApplication.run(LintServiceApplication.class, args);
    }
}
