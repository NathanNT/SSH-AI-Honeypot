# The box of a real director: this project's runner and one agent program. Build it on the machine that
# will run it. The agent package brings the publisher's own program with it.
ARG PYTHON_VERSION=3.14
FROM python:${PYTHON_VERSION}-slim
ARG AGENT=claude

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /app
COPY pyproject.toml README.md ./
COPY ssh_ai_honeypot ./ssh_ai_honeypot
# Pinned: the versions whose options were read in the source (see docs/en/director.md).
RUN case "$AGENT" in \
      claude) agent=claude-agent-sdk==0.2.205 ;; \
      codex) agent=openai-codex==0.180.0 ;; \
      *) echo "AGENT must be claude or codex" >&2; exit 1 ;; \
    esac \
    && pip install --no-cache-dir . "$agent" \
    && useradd --system --uid 10002 --no-create-home director

USER director
ENTRYPOINT ["ssh-ai-honeypot"]
CMD ["director", "box"]
