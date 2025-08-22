const snmp = require("net-snmp");
const ip = require("ip");
const os = require("os");

function getLocalSubnet() {
    const interfaces = os.networkInterfaces();
    for (const name of Object.keys(interfaces)) {
        for (const net of interfaces[name]) {
            if (net.family === "IPv4" && !net.internal) {
                return {
                    subnet: ip.subnet(net.address, net.netmask).networkAddress,
                    mask: net.netmask,
                    cidr: ip.cidrSubnet(net.address + "/" + net.netmask)
                };
            }
        }
    }
    throw new Error("No active network interface found!");
}



function scanSubnet() {
    const local = getLocalSubnet();
    console.log(`📡 Scanning subnet: ${local.subnet}/${local.cidr.subnetMaskLength}`);

    const community = "public"; // change if needed
    const oid = "1.3.6.1.2.1.1.1.0"; // sysDescr.0

    const hosts = [];
    for (let i = local.cidr.firstAddress; i <= ip.toLong(local.cidr.lastAddress); i++) {
        hosts.push(ip.fromLong(i));
    }

    console.log(hosts);
    

    hosts.forEach((host) => {
        const session = snmp.createSession(host, community, { timeout: 1000 });

        session.get([oid], (error, varbinds) => {
            if (!error && varbinds && varbinds[0] && !snmp.isVarbindError(varbinds[0])) {
                console.log(`✅ Found SNMP device: ${host} → ${varbinds[0].value.toString()}`);
            }
            session.close(); // ✅ close inside callback
        });
    });
}

scanSubnet();
