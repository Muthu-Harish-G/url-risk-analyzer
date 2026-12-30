import { createDatabase } from './db.js';
import { createApp } from './app.js';

const port = Number(process.env.PORT) || 3001;
const dataDir = process.env.DATABASE_DIR || 'data/pgdata';

try {
  const db = await createDatabase(dataDir);
  const app = createApp({ db });
  const server = app.listen(port, () => {
    console.log(`URL Risk Analyzer listening on http://localhost:${port}`);
  });

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    server.close(async () => {
      await db.close();
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
} catch (error) {
  console.error('Failed to start server:', error);
  process.exit(1);
}
