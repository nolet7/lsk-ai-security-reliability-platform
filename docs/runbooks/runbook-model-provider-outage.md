# Model provider outage or degradation

Applies to alerts ModelProviderFailing, ModelRouteCircuitOpen and SloBurnRateHigh on security-gateway inference.

Confirm which provider is failing: check provider_failure_ratio and circuit_open. If only one provider fails, the gateway itself is healthy.

Mitigate: disable the degraded model route when another enabled route exists for the same model. Use the approved action ops.set_model_route. It refuses to disable a model's last route.

If every provider fails, do not disable routes. Check outbound network policy, NAT and DNS, then contact the providers.

Verify: inference_failure_ratio returns below 5 percent and new requests report the fallback provider.

Recover: when the provider is healthy for 30 minutes, enable the route again with the same action.

Escalate to platform-sre lead if failure continues 15 minutes after mitigation.
