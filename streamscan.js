import snmp from "net-snmp";
import ip from "ip";
import pLimit from "p-limit";

const COMMUNITY = "public"; // SNMP community string
const OIDS = [
  "1.3.6.1.2.1.1.5.0", // sysName (hostname)
  "1.3.6.1.2.1.1.1.0"  // sysDescr (description)
];

// Query one device safely
function checkDevice(ipAddr) {
  return new Promise((resolve, reject) => {
    const session = snmp.createSession(ipAddr, COMMUNITY, { timeout: 1500 });

    session.on("error", (err) => {
      reject(err);
    });

    session.get(OIDS, (error, varbinds) => {
      session.close();

      if (error) {
        return reject(error);
      }

      const result = {
        ip: ipAddr,
        hostname: varbinds[0]?.value?.toString() || null,
        description: varbinds[1]?.value?.toString() || null
      };

      resolve(result);
    });
  });
}

// Generate IPs from CIDR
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

// Streaming scanner
async function scanNetwork(cidr) {
  const ips = getIPList(cidr);
  console.log(`📡 Scanning ${ips.length} addresses in ${cidr} ...\n`);

  const limit = pLimit(20); // max 20 concurrent requests

  let foundCount = 0;

  // Launch tasks immediately, results stream in
  for (const ipAddr of ips) {
    limit(() =>
      checkDevice(ipAddr)
        .then(res => {
          foundCount++;
          console.log(`✅ ${res.ip} | Host: ${res.hostname || "unknown"} | Desc: ${res.description || "N/A"}`);
        })
        .catch(() => {
          // silent fail for non-responders
        })
    );
  }

  // wait for all tasks to finish
  await limit.clearQueue();

  console.log(`\n📋 Scan complete. Found ${foundCount} devices.`);
}

// Example usage
scanNetwork("192.168.1.0/24");
