const snmp = require("net-snmp");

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

async function scanSubnet() {
  const devices = [];
  const base = "192.168.1.";
  const ip = base + "125"; // starting IP for scan
  const ip2 = "172.22.80.1"

//   const result = await queryDevice(base + "28");
//   console.log(result);
  
//   devices.push(result);
//         console.log(`✅ Found SNMP device: ${result.ip} (${result.name})`);

  for (let i = 1; i < 255; i++) {
    const ip = base + i;
    try {
      const result = await queryDevice(ip);
      if (result) {
        devices.push(result);
        console.log(`✅ Found SNMP device: ${result.ip} (${result.name})`);
      }
    } catch (e) {
      // ignore timeouts/errors
    }
  }

  console.log("Scan complete:", devices);
}

scanSubnet();
