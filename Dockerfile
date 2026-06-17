# SOC Trainer — company deployment
#   docker build -t soc-trainer .
#   docker run -d -p 8090:8090 --env-file .env -v soc_data:/app/data soc-trainer
FROM node:24-alpine

WORKDIR /app
COPY . .

# zero npm dependencies — nothing to install, nothing to audit
ENV NODE_ENV=production DATA_DIR=/app/data
RUN mkdir -p /app/data && addgroup -S soc && adduser -S soc -G soc && chown -R soc:soc /app/data
USER soc

EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8090/api/health || exit 1
CMD ["node", "server/index.js"]
