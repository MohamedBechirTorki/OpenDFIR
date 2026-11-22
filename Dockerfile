FROM python:3.12-slim

LABEL maintainer="Mohamed Lefi <thisishama@gmail.com>"
LABEL description="OpenDFIR - Open Source Digital Forensics Investigation Platform & MCP Server"

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY opendfir/ ./opendfir/
COPY tests/ ./tests/
COPY mcp_config.json ./

ENV PYTHONPATH=/app
ENV OPENDFIR_DATA_DIR=/app/data

EXPOSE 8080

CMD ["python3", "-m", "opendfir.api", "--host", "0.0.0.0", "--port", "8080"]
