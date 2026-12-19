# The image both Mitts sandboxes (reader and clerk) and the comparison agent run in.
# It holds tools only: no credentials, no network rules. OpenShell adds those at runtime.
FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 1000 -d /sandbox sandbox
USER sandbox
WORKDIR /sandbox
