const snmp = require("net-snmp");

function checkDevice(ip, community = "public") {
    return new Promise((resolve, reject) => {
        const session = snmp.createSession(ip, community);

        // Try walking system info OID
// | Info                       | OID                   |
// | -------------------------- | --------------------- |
// | **System Description**     | `1.3.6.1.2.1.1.1.0`   |
// | **System Uptime**          | `1.3.6.1.2.1.1.3.0`   |
// | **System Contact**         | `1.3.6.1.2.1.1.4.0`   |
// | **System Name (Hostname)** | `1.3.6.1.2.1.1.5.0`   |
// | **System Location**        | `1.3.6.1.2.1.1.6.0`   |
// | **Number of Interfaces**   | `1.3.6.1.2.1.2.1.0`   |
// | **Interface Names**        | `1.3.6.1.2.1.2.2.1.2` |
// | **Interface MAC Address**  | `1.3.6.1.2.1.2.2.1.6` |
// | **Interface Speed**        | `1.3.6.1.2.1.2.2.1.5` |

        session.get(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.6.0"], (error, varbinds) => {
            if (error) {
                session.close();
                return reject(error);
            } else {
                if (snmp.isVarbindError(varbinds[0])) {
                    session.close();
                    return reject(snmp.varbindError(varbinds[0]));
                }
                session.close();
                return resolve({
                    ip,
                    description: varbinds[0].value.toString()
                });
            }
        });
    });
}

// Example usage
checkDevice("192.168.0.54")
    .then(res => console.log("✅ Device found:", res))
    .catch(err => console.log("❌ Not responding:", err.message));
