-- Reservations are published with the creation job. Existing domains have no
-- rows and retain their original NICs. VM deletion releases the reservations.
CREATE TABLE vm_private_interfaces (
    vm_id TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    network TEXT NOT NULL,
    address TEXT NOT NULL,
    mac TEXT COLLATE NOCASE NOT NULL UNIQUE,
    target TEXT NOT NULL UNIQUE,
    PRIMARY KEY(vm_id, network),
    UNIQUE(network, address)
);
CREATE INDEX vm_primary_mac_nocase ON vms(mac_address COLLATE NOCASE);
