/**
 * Entry point. Configuration is resolved first, so a missing value stops the
 * process before it listens rather than after.
 */
import { loadConfig } from './config.js';
import { createMcpHttpServer } from './server.js';

const config = loadConfig();
createMcpHttpServer({ config }).listen(config.port, () => {
  // eslint-disable-next-line no-console
  console.log(`listening on :${config.port}, verifying against ${config.jwksUrl.href}`);
});
