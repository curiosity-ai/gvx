// A guest client of scripts/proxy-e2e.sh, the C#-only harness of the HTTP
// egress proxy (docs/port/http-proxy.md): Node's https module and fetch,
// which trust NODE_EXTRA_CA_CERTS.
const https = require('https');
const url = process.argv[2];
https.get(url, (res) => {
  let body = '';
  res.on('data', (d) => { body += d; });
  res.on('end', async () => {
    console.log('node-https status ' + res.statusCode);
    process.stdout.write(body);
    try {
      const r = await fetch(url + '-fetch');
      console.log('node-fetch status ' + r.status);
      process.stdout.write(await r.text());
    } catch (e) {
      console.log('fetch error: ' + e.message + ' ' + (e.cause ? e.cause.message : ''));
    }
  });
}).on('error', (e) => { console.log('error: ' + e.message); process.exit(1); });
