# Inference latency above target

Applies to SloBurnRateHigh for inference-latency and time-to-first-token.

Compare provider latency with total latency in a trace. The provider.call span shows provider time; rag.retrieve shows retrieval time; the rest is gateway work.

If one provider is slow, treat it as a provider degradation and follow the model provider outage runbook.

Time to first token equals total latency for buffered responses. Confidential traffic is always buffered by policy, so a rise can mean the traffic mix changed.

If the gateway itself is slow, check CPU throttling. PII analysis is CPU bound; add replicas before raising limits.
