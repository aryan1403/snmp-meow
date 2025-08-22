const snmp = require("net-snmp");
const ip = require("ip");
const pLimit = require("p-limit");

// SNMP community string
const COMMUNITY = "public";

// OIDs we want to query
const OIDS = [
  "1.3.6.1.2.1.1.5.0", // sysName (hostname)
  "1.3.6.1.2.1.1.1.0"  // sysDescr (description)
];

// Check a single device
function checkDevice(ipAddr) {
  return new Promise((resolve, reject) => {
    const session = snmp.createSession(ipAddr, COMMUNITY, { timeout: 1000 }); // 1s timeout

    session.get(OIDS, (error, varbinds) => {
      session.close();

      if (error) {
        return reject(error);
      }

      const result = {
        ip: ipAddr,
        hostname: varbinds[0]?.value?.toString(),
        description: varbinds[1]?.value?.toString()
      };

      resolve(result);
    });
  });
}

// Generate all IPs from a CIDR
function getIPList(cidr) {
  const range = ip.cidrSubnet(cidr);
  const start = ip.toLong(range.firstAddress);
  const end = ip.toLong(range.lastAddress);
  const ips = [];

  for (let i = start; i <= end; i++) {
    ips.push(ip.fromLong(i));
  }

  return ips;
}

// Main scan
async function scanNetwork(cidr) {
  const ips = getIPList(cidr);
  console.log(`📡 Scanning ${ips.length} addresses in ${cidr} ...`);

  const limit = pLimit(50); // max 50 concurrent SNMP requests
  const results = [];

  const tasks = ips.map(ipAddr =>
    limit(() =>
      checkDevice(ipAddr)
        .then(res => {
          console.log(`✅ Found device: ${res.ip} (${res.hostname || "unknown"})`);
          results.push(res);
        })
        .catch(() => {
          // ignore unreachable hosts
        })
    )
  );

  await Promise.all(tasks);

  console.log("\n📋 Devices found:");
  console.table(results);
  return results;
}

// Example: Scan a /24 subnet
scanNetwork("192.168.1.0/24");
