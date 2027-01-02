# Build from the REPO ROOT:  docker build -f deploy/operator/Dockerfile -t fortres-operator:dev .
FROM python:3.13-slim
WORKDIR /app
COPY deploy/operator/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY fortress_operator/ ./fortress_operator/
RUN adduser --disabled-password --gecos "" operator && chown -R operator /app
USER operator
# --standalone avoids needing lease/peering RBAC; watch all namespaces.
ENTRYPOINT ["kopf", "run", "-m", "fortress_operator.operator", "--standalone", "--all-namespaces"]
