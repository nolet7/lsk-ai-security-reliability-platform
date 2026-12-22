# OPA with the reviewed policies built in. A policy release is a new signed image
# digest, promoted and rolled back through GitOps like any other component.
FROM openpolicyagent/opa:1.10.0-static AS build
COPY security/policies /policies
RUN ["/opa", "test", "-b", "/policies"]
RUN ["/opa", "build", "-b", "/policies", "--ignore", "tests", "-o", "/tmp/bundle.tar.gz"]

FROM openpolicyagent/opa:1.10.0-static
COPY --from=build /tmp/bundle.tar.gz /bundle.tar.gz
USER 10001:10001
EXPOSE 8181
ENTRYPOINT ["/opa"]
CMD ["run", "--server", "--addr=0.0.0.0:8181", "--disable-telemetry", "--log-level=error", "-b", "/bundle.tar.gz"]
