# VulnHunter agent in a container (no Python needed on the host).
# Build from the unpacked rag/ folder:
#   docker build -t vulnhunter -f agent/Dockerfile .
# Run (analyzes the folder mounted at /code; Ollama runs on the host):
#   docker run --rm -v "${PWD}/examples:/code:ro" vulnhunter scan /code
FROM python:3.12-slim

WORKDIR /rag
COPY kb/ ./kb/
COPY index/ ./index/
COPY agent/vulnhunter/ ./agent/vulnhunter/

ENV PYTHONPATH=/rag/agent \
    PYTHONUNBUFFERED=1 \
    OLLAMA_HOST_URL=http://host.docker.internal:11434

ENTRYPOINT ["python", "-m", "vulnhunter"]
CMD ["--help"]
