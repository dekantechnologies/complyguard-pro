FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY complyguard_pro/ ./complyguard_pro/
CMD ["python", "-u", "complyguard_pro/complyguard_mcp_server.py"]
