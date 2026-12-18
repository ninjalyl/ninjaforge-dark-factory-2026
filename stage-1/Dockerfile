# Stdlib-only Python service: nothing to download at run time.
FROM python:3.12-alpine
WORKDIR /app
COPY . /app/
RUN rm -rf /app/data /app/planner_eval/__pycache__ && mkdir -p /app/data
ENV PORT=8080 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8080
CMD ["python", "-u", "/app/app.py"]
