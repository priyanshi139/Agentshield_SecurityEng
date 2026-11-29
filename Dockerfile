# Container-level isolation for the tool sandbox (NOT tested in the cloud workspace: Docker was not available there).
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m tool && chown -R tool /app/results /app/keys
USER tool
CMD ["python", "run_eval.py"]
# Run with least privilege:
#   docker build -t agentshield .
#   docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
#       -v "$(pwd)/results:/app/results" -v "$(pwd)/keys:/app/keys" agentshield
