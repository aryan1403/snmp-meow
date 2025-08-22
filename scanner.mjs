import snmp from "net-snmp";
import ip from "ip";
import pLimit from "p-limit";

const COMMUNITY = "public"; // SNMP community string
const OIDS = [
  "1.3.6.1.2.1.1.5.0", // sysName (hostname)
  "1.3.6.1.2.1.1.1.0",  // sysDescr (description),
  "1.3.6.1.2.1.1.3.0", // sysUpTime,
  "1.3.6.1.2.1.1.6.0", // sysLocation

];

// Query one device
function checkDevice(ipAddr) {
  return new Promise((resolve, reject) => {
    const session = snmp.createSession(ipAddr, COMMUNITY, { timeout: 1000 });

    session.get(OIDS, (error, varbinds) => {
      session.close();

      if (error) {
        return reject(error);
      }

      const result = {
        ip: ipAddr,
        hostname: varbinds[0]?.value?.toString() || null,
        description: varbinds[1]?.value?.toString() || null,
        uptime: varbinds[2]?.value?.toString() || null,
        location: varbinds[3]?.value?.toString() || null,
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

  const limit = pLimit(1); // max 50 concurrent requests
  const results = [];
  const nonResponders = [];

  const tasks = ips.map(ipAddr =>
    limit(() =>
      checkDevice(ipAddr)
        .then(res => {
          console.log(`✅ Found device: ${res.ip} (${res.hostname || "unknown"})`);
          results.push(res);
        })
        .catch(() => {
          // ignore non-responders
            nonResponders.push(ipAddr);
            // console.log(`❌ No response from ${ipAddr}`);
        })
    )
  );

  await Promise.all(tasks);

  console.log("\n📋 Devices found:");
  console.table(results);
//   console.log("\n📋 Non-responding devices:");
//     if (nonResponders.length > 0) {
//     console.table(nonResponders.map(ip => ({ ip })));
//   } else {
//     console.log("All devices responded.");
//   }

  return results;
}

// Example: scan a /24 subnet
// scanNetwork("10.148.141.0/24");
scanNetwork("192.168.1.0/24");
