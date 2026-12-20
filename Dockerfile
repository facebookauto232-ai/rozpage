# RozPage — one container, no build step, no npm packages.
FROM oven/bun:1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg fonts-noto-core && rm -rf /var/lib/apt/lists/*
COPY server.js config.json ./
COPY public ./public
ENV NODE_ENV=production
ENV DATA_DIR=/data
# Railway/Render set PORT themselves. The server reads process.env.PORT.
EXPOSE 8080
CMD ["bun", "server.js"]
