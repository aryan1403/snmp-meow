const { networkInterfaces } = require("os");
const snmp = require("net-snmp");

// Generate IP list for a subnet
function generateIPs(base, start, end) {
    let ips = [];
    for (let i = start; i <= end; i++) {
        ips.push(`${base}.${i}`);
    }
    return ips;
}

const community = "public";
const oids = ["1.3.6.1.2.1.1.5.0"]; // sysName


function queryDevice(ip) {
  return new Promise((resolve) => {
    const session = snmp.createSession(ip, community, { timeout: 1000 });

    session.get(oids, (error, varbinds) => {
      if (!error && varbinds && varbinds[0] && varbinds[0].value) {
        resolve({ ip, name: varbinds[0].value.toString() });
      } else {
        resolve(null); // no SNMP response
      }
      session.close();
    });
  });
}


// Scan function
async function scanNetwork() {
    const base = "192.168.1"; // change to your subnet
    const devices = [];
    const ips = generateIPs(base, 28, 125);

    

    for (let ip of ips) {
        try {
            const res = await queryDevice(ip);
            console.log(res);
            
            devices.push(res);
            console.log("✅ Found:", res.ip, res.description);
        } catch (e) {
            console.log("❌ Not responding:", ip, e.message);
            
            // Ignore devices not responding
        }
    }

    console.log("\n📡 Scan complete. Devices found:");
    console.log(devices);
}

scanNetwork();
