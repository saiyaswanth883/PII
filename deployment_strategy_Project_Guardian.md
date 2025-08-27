# Project Guardian 2.0 — Deployment Strategy (Summary)

## Goal
Place a low-latency, scalable PII detection & redaction layer that prevents PII leakage from logs, external integrations, and internal web apps without adding significant latency.

## Recommended approach: Multi-layer hybrid deployment
1. **Ingress / Gateway Plugin (Primary - Low latency)**  
   - Deploy PII redaction as a plugin at the API Gateway / Ingress Controller (e.g., Envoy filter, Kong plugin, or AWS API Gateway Lambda authorizer).  
   - Advantages: central point for external traffic and third-party integrations; consistent enforcement for incoming requests and responses to reduce the window of leakage.
   - Latency: implement fast path using compiled regex + lightweight heuristics in native language (Go/Rust/Java) or Envoy WASM for sub-ms processing for small payloads.
   - Scaling: scale with API Gateway / Envoy; stateless.

2. **Sidecar Redactor for services with heavy unstructured logs**  
   - For services that generate large/unstructured logs (app servers), deploy a sidecar container that intercepts outgoing logs, applies the redactor, and forwards sanitized logs to log aggregators (e.g., Fluentd/Fluent Bit).  
   - Advantages: protects logs at source, prevents storing plaintext PII in observability backends.

3. **DaemonSet / Agent at Logging/Collection Tier**  
   - Integrate the redaction step in the log collection pipeline (Fluentd plugin or Logstash filter). This is the last line of defense for logs before they touch storage (S3/ES).  
   - Advantage: lower-risk modification of pipeline; can run heavier NLP/NER models offline to improve detection.

4. **SDKs / Library (Optional, Developer-friendly)**  
   - Provide language SDKs (Python/Java/JS) with the same detection logic so app developers can opt-in to redact sensitive fields right inside their services for maximum developer-friendly enforcement.

5. **Central Policy Manager / UI**  
   - A policy server (lightweight) to maintain detection rules, suppression lists, and allow updates without redeploy. The deployment should support feature flags to roll rules gradually.

## Architecture diagram (conceptual)
- External traffic -> API Gateway (Envoy) [PII plugin -> sanitize] -> services (pods)
- App pods -> Sidecar (log redaction) -> Logging backend -> DaemonSet plugin (final check) -> long-term storage
- Policy manager -> pushes rules to Gateway Plugin, Sidecars, and DaemonSet agents.

## Tradeoffs & Justification
- **Latency**: Gateway plugin + compiled regex provides minimal latency for small request/responses. For heavy payloads, async redaction (logs) is acceptable to avoid blocking main request flow. Sidecar + DaemonSet ensures logs are cleaned without impacting user latency.
- **Scalability**: Stateless plugins and sidecars scale with existing infrastructure (Ingress and pods). DaemonSet scales with node count.
- **Cost**: Primary cost in compute for sidecars and policy orchestration; using lightweight heuristics in the hot path reduces cost. More expensive ML/NLP models can be used offline in batch on the logging tier.
- **Integration**: Gateway + sidecar + plugin model fits common microservices patterns (Kubernetes + Envoy/Ingress + Fluentd).
- **Accuracy improvements**: Start with regex + heuristics (fast). Gradually add a lightweight NER (e.g., spaCy) in the logging tier to retrain and refine rules; feed model false positive/negatives back into policy manager.

## Operational considerations
- **Monitoring & Audit**: Track redaction counts, false-positive alerts, and provide human-review queue for ambiguous events.
- **Privacy & Compliance**: Keep a secure audit trail (metadata only — do not record raw PII). Use role-based access and encryption at rest/in transit.
- **Rollout strategy**: Start in passive mode (log the would-be-redactions) -> evaluate FP/FN -> turn on active redaction in gateway for high-risk endpoints -> expand.

