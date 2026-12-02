package nixi.leafchecker.service;

import io.micrometer.core.instrument.MeterRegistry;
import nixi.leafchecker.engine.RequestException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/** Problem responses for every request path. Never echoes request content. */
@RestControllerAdvice
public class ProblemHandlers {
    private static final Logger LOG = LoggerFactory.getLogger(ProblemHandlers.class);
    private final MeterRegistry meters;

    public ProblemHandlers(MeterRegistry meters) {
        this.meters = meters;
    }


    @ExceptionHandler(RequestException.class)
    ResponseEntity<Map<String, Object>> badRequest(RequestException e) {
        meters.counter("nixi_lint_request_errors_total", "code", e.code()).increment();
        return ResponseEntity.status(e.httpStatus()).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(Map.of("status", e.httpStatus(), "code", e.code(), "message", e.getMessage()));
    }

    @ExceptionHandler(Bulkhead.Rejected.class)
    ResponseEntity<Map<String, Object>> rejected(Bulkhead.Rejected e) {
        meters.counter("nixi_lint_rejected_total").increment();
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header("Retry-After", "1").contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(Map.of("status", 503, "code", "OVERLOADED", "message", e.getMessage()));
    }

    @ExceptionHandler(org.springframework.web.servlet.resource.NoResourceFoundException.class)
    ResponseEntity<Map<String, Object>> notFound(Exception e) {
        return ResponseEntity.status(404).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(Map.of("status", 404, "code", "NOT_FOUND", "message", "no such endpoint"));
    }

    @ExceptionHandler(org.springframework.web.HttpRequestMethodNotSupportedException.class)
    ResponseEntity<Map<String, Object>> method(Exception e) {
        return ResponseEntity.status(405).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(Map.of("status", 405, "code", "METHOD_NOT_ALLOWED", "message", "method not allowed"));
    }

    @ExceptionHandler(org.springframework.web.HttpMediaTypeNotSupportedException.class)
    ResponseEntity<Map<String, Object>> mediaType(Exception e) {
        return ResponseEntity.status(415).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(Map.of("status", 415, "code", "UNSUPPORTED_MEDIA_TYPE", "message", "use application/json"));
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, Object>> internal(Exception e) {
        // No decision (and no approval) leaves the service when evaluation or audit fails.
        LOG.error("internal error: {}", e.toString());
        meters.counter("nixi_lint_request_errors_total", "code", "INTERNAL").increment();
        return ResponseEntity.status(503).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(Map.of("status", 503, "code", "INTERNAL", "message", "evaluation unavailable; signing must be held"));
    }
}
