# ATIDEP dashboard image (FYP-II). Built by docker-compose.yml.
# Stage 1 builds the React frontend; stage 2 runs the Flask dashboard with the gate.
# No malware and no external datasets are copied in (see .dockerignore).

FROM node:24-slim AS frontend
WORKDIR /src
COPY dashboard/frontend/package.json dashboard/frontend/package-lock.json ./
RUN npm ci
COPY dashboard/frontend/ ./
RUN npm run build

FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt requirements-ml.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt
# Module 5 (LSTM, CAPE family model) needs PyTorch (CPU, about 200 MB). Off by default.
ARG WITH_ML=0
RUN if [ "$WITH_ML" = "1" ]; then python -m pip install --no-cache-dir -r requirements-ml.txt; fi
COPY . .
COPY --from=frontend /src/dist dashboard/frontend/dist
ENV ATIDEP_HOST=0.0.0.0 \
    ATIDEP_PORT=5000 \
    ATIDEP_LIBRARY_DB=/data/rule_library.db \
    ATIDEP_COVERAGE_DB=/data/coverage_history.db \
    PYTHONUNBUFFERED=1
EXPOSE 5000
CMD ["python", "-m", "dashboard.serve"]
