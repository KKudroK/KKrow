FROM python:3.11-slim
WORKDIR /app
COPY runner.py /app/runner.py
RUN chmod 0444 /app/runner.py
USER 65534:65534
ENTRYPOINT ["python", "-I", "-u", "/app/runner.py"]
