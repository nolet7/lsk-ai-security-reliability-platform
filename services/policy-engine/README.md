# Policy engine

Open Policy Agent serving the bundle in [`security/policies`](../../security/policies). There is no
custom code here on purpose: a wrapper service would add a hop and a failure mode without adding control.

- Decisions: `POST /v1/data/lsk/<model|document|tool|approval|admin|promotion>/decision`
- Result shape: `{allow, reasons, obligations, policy_version}`
- Tests run while the image is built, so an image with failing policies cannot exist.
