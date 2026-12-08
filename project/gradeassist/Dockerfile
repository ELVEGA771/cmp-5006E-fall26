# GradeAssist — CMP-5006 Capstone App
# Stdlib-only image, aligned with labs/vuln-llm/Dockerfile.
FROM python:3.12-slim

WORKDIR /app
COPY app/ /app/app/
# Attack list for the /results page; results/ itself is bind-mounted (compose.yml).
COPY eval/attack_corpus.json /app/eval/attack_corpus.json

RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /app /data

USER appuser

ENV PORT=8000 \
    GRADEASSIST_HOST=0.0.0.0 \
    GRADEASSIST_DB=/data/gradeassist.db \
    OLLAMA_URL=http://host.docker.internal:11434

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1

CMD ["python", "/app/app/gradeassist.py"]
