# RozPage — one container, no build step, no npm packages.
FROM oven/bun:1
WORKDIR /app
COPY server.js config.json ./
COPY public ./public
ENV NODE_ENV=production
ENV DATA_DIR=/data
# Railway/Render set PORT themselves. The server reads process.env.PORT.
EXPOSE 8080
VOLUME ["/data"]
CMD ["bun", "server.js"]
