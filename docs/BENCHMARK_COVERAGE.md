# Benchmark hardening backlog

Total rules **2437** - auto **1178**, params **514**, explained **230**, unfixed **0**, review **515**.

## Unfixed - the audit scores it, nothing fixes it

## Not a setting - scored, no fix, and why

### Palo Alto PAN-OS - 10

- `PANOS-0.1` [upgrade] PAN-OS is a release the benchmark covers (10.x or newer)
  - the release the firewall runs: an upgrade, not a setting
- `PANOS-1.1.1.2` [device-set] SNMPv3 traps should be configured
  - the SNMPv3 user and its auth/priv passwords the traps use
- `PANOS-2.2` [console-only] Ensure that WMI probing is disabled
  - User-ID probing: the write is not readable back, so it could not be verified
- `PANOS-3.2` [device-set] Ensure 'High Availability' requires Link Monitoring and/or Path Monitoring
  - the link group or path group the pair fails over on
- `PANOS-6.4` [other] Ensure DNS sinkholing is configured on all anti-spyware profiles in use
  - DNS sinkhole: the sinkhole address and the DNS policy behind it
- `PANOS-6.13` [device-set] Ensure alerting after a threshold of credit card or Social Security numbers is detected is enabled
  - a data filtering rule with the credit-card and SSN patterns
- `PANOS-6.17` [other] Ensure that all zones have Zone Protection Profiles with all Reconnaissance Protection settings
  - reconnaissance thresholds that depend on the zone's traffic
- `PANOS-6.18` [other] Ensure all zones have Zone Protection Profiles that drop specially crafted packets
  - which malformed and spoofed packets this network actually sees
- `PANOS-6.21` [other] Ensure that 'Wildfire Inline ML' on antivirus profiles are set to enable for all file types
  - Inline ML: the model and the file types it is enabled for
- `PANOS-8.1` [other] Ensure 'SSL Forward Proxy Policy' for traffic destined to the Internet is configured
  - a forward-proxy decryption rule: a rule to design, not a switch

### vCenter - 9

- `VC-1.1` [upgrade] vCenter is a supported release (7.0 or newer)
  - the release the appliance runs: an upgrade, not a setting
- `VC-4.1` [service] The vpxd configuration is present
  - the presence of vpxd's configuration file; a missing one is a broken service, not a value to write
- `VC-4.3` [device-set] The SSO session times out
  - the SSO session timeout lives in the STS configuration the appliance writes itself and does not expose for a write
- `VC-6.1` [other] The machine SSL certificate has not expired
  - a certificate's expiry date: renewing it needs a CA and a restart of the services that use it
- `VC-6.2` [other] The machine SSL certificate is not VMware's default
  - which machine certificate is installed: replacing VMware's default needs a CA-signed one the operator holds
- `VC-4.5` [other] The SSO administrator group is small and named
  - who belongs to the SSO administrators group: administrators are named by the organisation
- `VC-6.3` [device-set] The TLS protocols are 1.2 or newer
  - the TLS protocol set is applied by the appliance's own configuration service (VAMI), which this module does not drive
- `VC-6.4` [other] The certificates are renewed before they expire
  - when certificates are renewed is a schedule the operator keeps, not a value on the appliance
- `VC-8.5` [other] Lockdown mode is used where it applies
  - lockdown mode is a property of each host, changed through the vSphere API by an account holding Host.AccessManager

### pfSense - 6

- `PFSENSE-0.1` [upgrade] pfSense is a release the benchmark covers (2.5 or newer)
  - the release the device runs: an upgrade, not a setting
- `PFSENSE-4.1.1` [console-only] Ensure no Allow Rule with Any in the Destination field is present
  - whether an allow rule may name `any` as its destination is a firewall design decision; the product cannot choose the network that should narrow it
- `PFSENSE-4.1.2` [console-only] Ensure no Allow Rule with Any in the Source field is present
  - whether an allow rule may name `any` as its source is a firewall design decision; the product cannot choose the network that should narrow it
- `PFSENSE-4.1.3` [console-only] Ensure no Allow Rule with Any in the Services field is present
  - whether an allow rule may name `any` as its service is a firewall design decision; the product cannot choose the ports that should narrow it
- `PFSENSE-5.1.3` [shell.file] Ensure the NET-SNMP package is installed and configured securely
  - installing the NET-SNMP package needs the device's own package manager and a repository the operator controls
- `PFSENSE-5.4.1` [console-only] Ensure RADIUS or LDAP is used for VPN authentication
  - the audit reads whether an authentication server exists, the same thing 2.2 now writes; moving the VPN users onto it is a per-user decision

### Oracle - 5

- `ORA-4.2` [sql.grant] Ensure No Custom 'ORACLE_MAINTAINED' Users Exist
  - which ORACLE_MAINTAINED users are legitimate is the application owner's decision, and dropping one cannot be undone
- `ORA-4.5` [other] Ensure The Latest Version of The Password File Is Used
  - recreating the password file stops every instance and runs ORAPWD on the host; this module reaches the database over SQL only
- `ORA-4.6` [other] Ensure That Users In Different RAC Instances Are Identical In PW Files
  - the password files of the RAC instances are host files that have to be identical; comparing and replacing them is a host operation
- `ORA-4.8` [other] Ensure That Database Link Passwords Are Using The Latest Encryption
  - re-encrypting a database link's password needs the password itself, which the product does not hold
- `ORA-DEFAULT-PORT` [other] Change the default port numbers that connect to Oracle
  - the listener port every client and firewall rule is configured for; moving it is a migration

### Check Point Gaia - 5

- `GAIA-1.1` [upgrade] Gaia is a supported release (R81 or newer)
  - the release the appliance runs: an upgrade, not a setting
- `GAIA-3.1` [other] Every account has a password
  - which accounts exist and what their passwords are is the operator's; the product cannot set a password it does not hold
- `GAIA-3.5` [other] Accounts are not shared between administrators
  - whether an account is shared between people is a fact about the organisation
- `GAIA-3.6` [other] Administrators have only the role they need
  - the role an administrator needs follows from their job, which the device's configuration does not record
- `GAIA-8.2` [policy] A backup of the configuration is scheduled
  - the destination and schedule of a configuration backup are the site's own

### Kubernetes - 4

- `K8S-5.2.12` [other] Minimize the admission of HostPath volumes
  - a hostPath volume: what replaces it depends on what the workload reads
- `K8S-5.2.13` [service] Minimize the admission of containers which use HostPorts
  - a hostPort: how the port is exposed instead is the workload's design
- `K8S-5.4.1` [other] Prefer using Secrets as files over Secrets as environment variables
  - a Secret in the environment: the application has to be changed to read a file
- `K8S-5.7.4` [other] The default namespace should not be used
  - an object in `default`: where it belongs is the operator's decision

### MySQL - 4

- `MYSQL-1.4` [other] Verify That the MYSQL_PWD Environment Variable is Not in Use
  - the variable is in the environment of a process something else started; which script that is cannot be read from the server
- `MYSQL-3.10` [other] Secure MySQL Keyring
  - the keyring is a component that has to be installed and configured before the server can be told to use it
- `MYSQL-4.9` [shell.file] Use MySQL TDE for at rest data encryption
  - TDE needs a keyring component and an encrypted tablespace; the component a release ships differs between 5.7 and 8.0
- `MYSQL-4.10` [shell.file] Use MySQL TDE for At-Rest Data Encryption
  - TDE needs a keyring component and an encrypted tablespace; the component a release ships differs between 5.7 and 8.0

### VMware ESXi - 4

- `ESXI-3.1` [other] Host should deactivate SSH
  - SSH is this module's own transport: turning it off in the same session ends the run and leaves no way back in
- `ESXI-3.20` [other] Host must enable lockdown mode
  - lockdown mode is entered over the vSphere API, and from the host it ends the SSH session it is entered from
- `ESXI-3.21` [other] Host should enable strict lockdown mode
  - strict lockdown also stops the DCUI, so entering it from the host removes the console as well as the SSH session
- `ESXI-VDS-PORT-OVERRIDE` [other] Ensure port-level configuration overrides are disabled.
  - port-level overrides belong to the distributed switch, which is vCenter's object and not the host's

### Active Directory - 3

- `AD-DOM-2.11` [upgrade] Ensure no enabled computer runs an unsupported Windows version
  - which computers run which Windows version is inventory the domain reports, not a value to write
- `AD-DOM-4.3` [other] Ensure every domain controller runs a supported Windows Server version
  - the Windows release of each domain controller: replacing or upgrading one is a migration
- `AD-DOM-4.8` [policy] Ensure LAPS manages the local administrator password of at least 95% of Windows computers
  - LAPS coverage is what the machines report back after the policy reaches them; the product cannot make a machine report

### DNS Server - 3

- `DNS-CM-11` [other] Ensure the DNS server runs a supported Windows Server version
  - the Windows release of the server: an upgrade, not a setting
- `DNS-CM-12` [other] Ensure the DNS server hosts no roles beyond DNS and Active Directory
  - which roles a server holds is how it was deployed; removing one is a migration
- `DNS-SC-4` [config-key] Ensure automatic key rollover is enabled for DNSSEC keys
  - the rollover schedule and key lifetime of a DNSSEC zone are the zone owner's policy

### PostgreSQL - 3

- `PG-1.4` [other] Ensure Data Cluster Initialized Successfully
  - whether initdb has run: an uninitialised cluster is not serving, so there is nothing to write to it
- `PG-1.7` [other] Verify That the 'PGPASSWORD' Environment Variable is Not in Use
  - the variable is in the environment of a process something else started; which script that is cannot be read from the server
- `PG-8.2` [shell.file] Ensure the backup and restore tool, 'pgBackRest', is installed and configured
  - installing and configuring pgBackRest needs a repository, a stanza and a destination the operator defines

### DHCP Server - 2

- `DHCP-AC-3` [other] Ensure the DHCP role does not run on a domain controller
  - whether the DHCP role runs on a domain controller is how the server was deployed
- `DHCP-AC-4` [other] Ensure the DHCP server runs a supported Windows Server version
  - the Windows release of the server: an upgrade, not a setting

### MariaDB - 2

- `MDB-1.4` [other] Verify That the MYSQL_PWD Environment Variable is Not in Use
  - the variable is in the environment of a process something else started; which script that is cannot be read from the server
- `MDB-4.9` [other] Enable data-at-rest encryption in MariaDB
  - data-at-rest encryption needs the file-key-management plugin loaded and an encrypted tablespace before any setting can be written

### Cisco IOS XR - 23

CIS Cisco IOS XR 7.x v1.0.1: 53 controls (34 automated audits and 19 manual reviews), plus one product release check. Twelve controls have executable hardening templates. They stage changes in exclusive configuration mode, commit only after staging succeeds, and require a passing re-audit. The controls below still have an automated audit, but changing them requires operator review. Live commit and rollback behavior has not been validated on a router.

- `IOSXR-0.1` IOS XR is a release the benchmark covers (7.x)
- `IOSXR-1.1.1.1` TACACS+
- `IOSXR-1.1.1.2` RADIUS
- `IOSXR-1.1.2.1` console authentication
- `IOSXR-1.1.2.2` vty line authentication
- `IOSXR-1.1.3.1` Configure Authorization
- `IOSXR-1.1.4.1` exec accounting
- `IOSXR-1.1.4.2` command accounting
- `IOSXR-1.1.4.3` network accounting
- `IOSXR-1.1.4.4` system accounting
- `IOSXR-1.4.1` Enable logging
- `IOSXR-1.4.4` Set IP address for 'logging host'
- `IOSXR-1.5.7` Set 'priv' for each 'snmp-server group' using SNMPv3
- `IOSXR-1.5.8` Require 'aes 128' as minimum for 'snmp-server user' when using SNMPv3
- `IOSXR-1.6.1` Disable Telnet Access
- `IOSXR-1.9` Management plane protection
- `IOSXR-2.1.1.1` Authentication (EIGRP)
- `IOSXR-2.1.2.1` Authentication (OSPF)
- `IOSXR-2.1.4.1` Authentication (IS-IS)
- `IOSXR-2.1.5.1` Authentication (RIP)
- `IOSXR-2.1.6` Key chains
- `IOSXR-2.3.1` Authentication (VRRP)
- `IOSXR-2.4.1` Authentication (HSRP)

### Sophos Firewall - 2

- `SOPHOS-1.2.1` [console-only] Ensure SNMPv3 is selected for queries and traps
  - the device's API exposes the community string but not an SNMPv3 user and its authentication and privacy secrets
- `SOPHOS-5.10` [other] Ensure No Firewall Rules with source `ANY`, service `ANY` and destination `ANY`
  - a rule that allows any source to any destination on any service is replaced by rules the topology defines

### Redis - 1

- `REDIS-1.1` [upgrade] Redis is a supported release (7.0 or newer)
  - the release the server runs: an upgrade, not a setting

### Cisco NX-OS - 1

- `NXOS-0.1` [upgrade] NX-OS is a release the benchmark covers (9.3 or newer)
  - the release the switch runs: an upgrade, not a setting

### Juniper Junos - 139

CIS Juniper OS Benchmark v2.1.0: 148 configuration-based audits and 30 manual
reviews, plus one informational release check. Ten controls offer a verified
fix: `6.10.3.4`, `6.10.5.7`, `6.10.7`, `6.10.9`, `6.15`–`6.18`, `6.21`, and
`6.22`. The other scored controls require operator-owned remediation; do not
infer credentials, management access, platform support, or topology.

The collector evaluates the active explicit configuration. Inherited or
logical-system configuration requires review; protocols and interfaces in
routing instances are not treated as absent. The pre-change inventory is for
reference, not restoration. Hardening uses exclusive configuration mode, a
fresh audit, and rollback to the run baseline only when all later commits
belong to the same run. This is not a device-side rollback timer: if access
is lost or the history changed outside the run, review from the console.

### F5 BIG-IP - 1

- `BIGIP-0.1` [upgrade] BIG-IP is a release the benchmark covers (16.x or newer)
  - the release the device runs: an upgrade, not a setting

### Huawei VRP - 1

- `HUAWEI-1.1` [upgrade] VRP is a supported release
  - the release the device runs: an upgrade, not a setting

### H3C - 1

- `H3C-1.1` [upgrade] Comware is a supported release (7.x or newer)
  - the release the device runs: an upgrade, not a setting

### MikroTik - 1

- `MIKROTIK-1.1` [upgrade] RouterOS is a supported release (7.x or newer)
  - the release the device runs: an upgrade, not a setting

## Review - the document reports it for review

### VMware ESXi - 70

- `ESXI-1.1` [hardware] Host hardware must have auditable, authentic, and up to date system & device firmware
- `ESXI-1.2` [hardware] Host hardware must enable UEFI Secure Boot
- `ESXI-1.3` [hardware] Host hardware must enable Intel TXT, if available
- `ESXI-1.4` [hardware] Host hardware must enable and configure a TPM 2.0
- `ESXI-1.5` [hardware] Host integrated hardware management controller must be secure
- `ESXI-1.6` [hardware] Host integrated hardware management controller must enable time synchronization
- `ESXI-1.7` [device-set] Host integrated hardware management controller must enable remote logging of events
- `ESXI-1.8` [hardware] Host integrated hardware management controller must secure authentication
- `ESXI-1.9` [hardware] Host hardware must enable AMD SEV-ES, if available
- `ESXI-1.10` [hardware] Host hardware must enable Intel SGX, if available
- `ESXI-1.11` [hardware] Host hardware must secure unused external hardware ports
- `ESXI-1.12` [hardware] Host integrated hardware management controller must deactivate internal networking
- `ESXI-2.1` [upgrade] Host must run software that has not reached End of General Support status
- `ESXI-2.2` [upgrade] Host must have all software updates installed
- `ESXI-2.11` [other] Host must use sufficient entropy for cryptographic operations
- `ESXI-2.12` [device-set] Host must enable volatile key destruction
- `ESXI-3.16` [device-set] Host must configure a session timeout for the API
- `ESXI-3.19` [service] Host must have an accurate Exception Users list
- `ESXI-3.22` [other] Host must deny shell access for the dcui account
- `ESXI-3.23` [sql.grant] Host must deny shell access for the vpxuser account
- `ESXI-3.26` [other] Host must enable the highest version of TLS supported
- `ESXI-4.3` [other] Host must log sufficient information for events
- `ESXI-4.11` [device-set] Host must use strict x509 verification for TLS-enabled remote logging endpoints
- `ESXI-5.11` [other] Host must isolate management communications
- `ESXI-6.1.1` [other] Host CIM services, if enabled, must limit access
- `ESXI-6.2.1` [other] Host must isolate storage communications
- `ESXI-6.2.2` [other] Host must ensure all datastores have unique names
- `ESXI-6.3.2` [other] Host iSCSI client, if enabled, must employ unique CHAP authentication secrets
- `ESXI-6.4.1` [other] Host SNMP services, if enabled, must limit access
- `ESXI-7.1` [hardware] Virtual machines must enable Secure Boot
- `ESXI-7.2` [device-set] Virtual machines must require encryption for vMotion
- `ESXI-7.3` [device-set] Virtual machines must require encryption for Fault Tolerance
- `ESXI-7.5` [device-set] Virtual machines must be configured to lock when the last console connection is closed
- `ESXI-7.11` [other] Virtual machines must remove unnecessary AHCI devices
- `ESXI-7.20` [other] Virtual machines must limit access through the "dvfilter" network API
- `ESXI-7.25` [other] Virtual machines must enable diagnostic logging
- `ESXI-7.29` [upgrade] Virtual machines should have virtual machine hardware version 19 or newer
- `ESXI-8.1` [policy] VMware Tools must be a version that has not reached End of General Support status
- `ESXI-8.2` [policy] VMware Tools must have all software updates installed
- `ESXI-8.3` [policy] VMware Tools should configure automatic upgrades as appropriate for the environment
- `ESXI-8.4` [policy] VMware Tools on deployed virtual machines must prevent being recustomized
- `ESXI-8.5` [policy] VMware Tools must limit the automatic addition of features
- `ESXI-8.6` [policy] VMware Tools must limit the automatic removal of features
- `ESXI-8.7` [policy] VMware Tools must deactivate GlobalConf unless required
- `ESXI-8.8` [policy] VMware Tools must deactivate ContainerInfo unless required
- `ESXI-8.9` [policy] VMware Tools must deactivate Appinfo information gathering unless required
- `ESXI-8.10` [policy] VMware Tools must deactivate Guest Store Upgrade operations unless required
- `ESXI-8.11` [policy] VMware Tools must deactivate Service Discovery unless required
- `ESXI-8.12` [policy] VMware Tools must limit the use of MSI transforms when reconfiguring VMware Tools
- `ESXI-8.13` [policy] VMware Tools must enable VMware Tools logging
- `ESXI-8.14` [policy] VMware Tools must send VMware Tools logs to the system log service
- `ESXI-8.15` [policy] VMware Tools must deactivate Guest Operations unless required
- `ESXI-KERNEL-MODULES` [esxcli] Ensure no unauthorized kernel modules are loaded on the host
- `ESXI-HOST-CERT` [other] Ensure default self-signed certificate for ESXi communication is not used
- `ESXI-SNMP` [esxcli] Ensure SNMP is configured properly
- `ESXI-REVOKED-CERTS` [other] Ensure expired and revoked SSL certificates are removed from the ESXi server
- `ESXI-AUTH-PROXY` [other] Ensure vSphere Authentication Proxy is used when adding hosts to Active Directory
- `ESXI-VDS-HEALTHCHECK` [other] Ensure VDS health check is disabled
- `ESXI-AD-AUTH` [other] Ensure Active Directory is used for local user authentication
- `ESXI-ESX-ADMINS-GROUP` [other] Ensure only authorized users and groups belong to the esxAdminsGroup group
- `ESXI-SSH-AUTHORIZED-KEYS` [policy] Ensure the SSH authorized_keys file is empty
- `ESXI-EXPOSED-CONFIG` [policy] Ensure contents of exposed configuration files have not been modified
- `ESXI-VLAN-RESERVED` [hardware] Ensure port groups are not configured to VLAN values reserved by upstream physical switches
- `ESXI-VDS-NETFLOW` [other] Ensure Virtual Distributed Switch Netflow traffic is sent to an authorized collector
- `ESXI-VM-SUPERFLUOUS` [other] Ensure unnecessary or superfluous functions inside VMs are disabled
- `ESXI-VM-CONSOLE-USE` [hardware] Ensure use of the VM console is limited
- `ESXI-VM-SERIAL-SECURE` [other] Ensure secure protocols are used for virtual serial port access
- `ESXI-VM-DEPLOY-STD` [policy] Ensure standard processes are used for VM deployment
- `ESXI-VM-LIMITS` [device-set] Ensure VM limits are configured correctly
- `ESXI-VM-VGA-ONLY` [device-set] Ensure all but VGA mode on virtual machines is disabled

### Docker - 62

- `DKR-1.1.1` [other] Ensure a separate partition for containers has been created
- `DKR-1.1.2` [other] Ensure only trusted users are allowed to control Docker daemon
- `DKR-1.2.1` [policy] Ensure the container host has been Hardened
- `DKR-1.2.2` [other] Ensure that the version of Docker is up to date
- `DKR-2.1` [other] Run the Docker daemon as a non-root user, if possible
- `DKR-2.6` [other] Ensure aufs storage driver is not used
- `DKR-2.7` [other] Ensure devicemapper storage driver is not used
- `DKR-2.13` [shell.file] Ensure that authorization for Docker client commands is enabled
- `DKR-2.18` [other] Ensure that a daemon-wide custom seccomp profile is applied if appropriate
- `DKR-4.1` [other] Ensure that a user for the container has been created
- `DKR-4.2` [other] Ensure that containers use only trusted base images
- `DKR-4.3` [service] Ensure that unnecessary packages are not installed in the container
- `DKR-4.4` [other] Ensure images are scanned and rebuilt to include security patches
- `DKR-4.5` [other] Ensure that HEALTHCHECK instructions have been added to container images
- `DKR-4.6` [other] Ensure update instructions are not used alone in Dockerfiles
- `DKR-4.7` [other] Ensure setuid and setgid permissions are removed
- `DKR-4.8` [other] Ensure that COPY is used instead of ADD in Dockerfiles
- `DKR-4.9` [other] Ensure secrets are not stored in Dockerfiles
- `DKR-4.10` [shell.file] Ensure only verified packages are installed
- `DKR-4.11` [other] Ensure all signed artifacts are validated
- `DKR-5.2` [other] Ensure that, if applicable, an AppArmor Profile is enabled
- `DKR-5.3` [other] Ensure that, if applicable, SELinux security options are set
- `DKR-5.4` [other] Ensure that Linux kernel capabilities are restricted within containers
- `DKR-5.5` [other] Ensure that privileged containers are not used
- `DKR-5.6` [other] Ensure sensitive host system directories are not mounted on containers
- `DKR-5.7` [config-key] Ensure sshd is not run within containers
- `DKR-5.8` [other] Ensure privileged ports are not mapped within containers
- `DKR-5.9` [service] Ensure that only needed ports are open on the container
- `DKR-5.10` [other] Ensure that the host's network namespace is not shared
- `DKR-5.11` [other] Ensure that the memory usage for containers is limited
- `DKR-5.12` [other] Ensure that CPU priority is set appropriately on containers
- `DKR-5.13` [other] Ensure that the container's root filesystem is mounted as read only
- `DKR-5.14` [other] Ensure that incoming container traffic is bound to a specific host interface
- `DKR-5.15` [other] Ensure that the 'on-failure' container restart policy is set to '5'
- `DKR-5.16` [other] Ensure that the host's process namespace is not shared
- `DKR-5.17` [other] Ensure that the host's IPC namespace is not shared
- `DKR-5.18` [other] Ensure that host devices are not directly exposed to containers
- `DKR-5.19` [other] Ensure that the default ulimit is overwritten at runtime if needed
- `DKR-5.20` [other] Ensure mount propagation mode is not set to shared
- `DKR-5.21` [other] Ensure that the host's UTS namespace is not shared
- `DKR-5.22` [other] Ensure the default seccomp profile is not Disabled
- `DKR-5.23` [policy] Ensure that docker exec commands are not used with the privileged option
- `DKR-5.24` [policy] Ensure that docker exec commands are not used with the user=root option
- `DKR-5.25` [other] Ensure that cgroup usage is confirmed
- `DKR-5.26` [other] Ensure that the container is restricted from acquiring additional privileges
- `DKR-5.27` [other] Ensure that container health is checked at runtime
- `DKR-5.28` [other] Ensure that Docker commands always make use of the latest version of their image
- `DKR-5.29` [other] Ensure that the PIDs cgroup limit is used
- `DKR-5.30` [other] Ensure that Docker's default bridge "docker0" is not used
- `DKR-5.31` [other] Ensure that the host's user namespaces are not shared
- `DKR-5.32` [other] Ensure that the Docker socket is not mounted inside any containers
- `DKR-6.1` [policy] Ensure that image sprawl is avoided
- `DKR-6.2` [config-key] Ensure that container sprawl is avoided
- `DKR-7.1` [other] Ensure that the minimum number of manager nodes have been created in a swarm
- `DKR-7.2` [service] Ensure that swarm services are bound to a specific host interface
- `DKR-7.3` [device-set] Ensure that all Docker swarm overlay networks are encrypted
- `DKR-7.4` [other] Ensure that Docker's secret management commands are used for managing secrets in a swarm cluster
- `DKR-7.6` [policy] Ensure that the swarm manager auto-lock key is rotated periodically
- `DKR-7.7` [device-set] Ensure that node certificates are rotated as appropriate
- `DKR-7.8` [other] Ensure that CA certificates are rotated as appropriate
- `DKR-7.9` [service] Ensure that management plane traffic is separated from data plane traffic
- `DKR-4.5CT` [device-set] Ensure Content trust for Docker is Enabled

### SharePoint - 39

- `SP-2016-2.1` [console-only] Ensure 'Block File Types' is configured to match the enterprise blacklist
- `SP-2016-2.3` [other] Ensure the SharePoint setup account is configured with the minimum privileges in Active Directory
- `SP-2016-2.4` [other] Ensure SharePoint provides the ability to prohibit the transfer of unsanctioned content
- `SP-2016-2.5` [other] Ensure the SharePoint setup account is configured with the minimum privileges on SQL Server
- `SP-2016-2.6` [other] Ensure the SharePoint farm service account is configured with the minimum privileges on SQL Server
- `SP-2016-2.7` [sql.grant] Ensure a separate organizational unit (OU) in Active Directory exists for SharePoint objects
- `SP-2016-2.8` [other] Ensure the SharePoint Central Administration site is not accessible from external connections
- `SP-2016-2.9` [policy] Ensure Dbcreator and Securityadmin roles are only used as needed
- `SP-2016-2.10` [console-only] Ensure that the SharePoint Online Web Part Gallery component is configured with the secure setting
- `SP-2016-3.2` [policy] Ensure SharePoint implements an information system isolation boundary
- `SP-2016-3.3` [other] Ensure SharePoint implements security functions as a layered structure
- `SP-2016-3.4` [console-only] Ensure SharePoint identifies data type, specification, and usage when transferring information
- `SP-2016-3.9` [other] Ensure SharePoint application servers are protected by a reverse proxy
- `SP-2016-3.10` [other] Ensure SharePoint database servers are segregated from application servers
- `SP-2016-3.11` [other] Ensure the SharePoint Central Administration interface is not hosted in the DMZ
- `SP-2016-4.1` [policy] Ensure SharePoint displays an approved system use notification message or banner
- `SP-2016-5.1` [console-only] Ensure auditable events and diagnostic tracking settings are configured
- `SP-2016-5.2` [policy] Ensure remote sessions for accessing security functions are audited
- `SP-2016-6.1` [device-set] Ensure the SQL Server component to SharePoint listens on a non-default port
- `SP-2016-7.2` [other] Ensure the SafeControls list is set to the minimum set of controls needed
- `SP-2019-2.1` [console-only] Ensure 'Blocked File Types' is configured to match the enterprise blacklist
- `SP-2019-2.3` [other] Ensure the SharePoint setup account is configured with the minimum privileges in Active Directory
- `SP-2019-2.4` [other] Ensure the SharePoint setup account is configured with the minimum privileges on SQL Server
- `SP-2019-2.5` [other] Ensure the SharePoint farm service account is configured with the minimum privileges on SQL Server
- `SP-2019-2.6` [sql.grant] Ensure a separate organizational unit (OU) in Active Directory exists for SharePoint objects
- `SP-2019-2.7` [other] Ensure the SharePoint Central Administration site is not accessible from external connections
- `SP-2019-2.8` [policy] Ensure Dbcreator and Securityadmin roles are only used as needed
- `SP-2019-2.9` [console-only] Ensure that the SharePoint Online Web Part Gallery component is configured with the secure setting
- `SP-2019-3.2` [policy] Ensure SharePoint implements an information system isolation boundary
- `SP-2019-3.3` [other] Ensure SharePoint implements security functions as a layered structure
- `SP-2019-3.4` [console-only] Ensure SharePoint identifies data type, specification, and usage when transferring information
- `SP-2019-3.9` [other] Ensure SharePoint application servers are protected by a reverse proxy
- `SP-2019-3.10` [other] Ensure SharePoint database servers are segregated from application servers
- `SP-2019-3.11` [other] Ensure the SharePoint Central Administration interface is not hosted in the DMZ
- `SP-2019-4.1` [policy] Ensure SharePoint displays an approved system use notification message or banner
- `SP-2019-5.1` [console-only] Ensure auditable events and diagnostic tracking settings are configured
- `SP-2019-5.2` [policy] Ensure remote sessions for accessing security functions are audited
- `SP-2019-6.1` [device-set] Ensure the SQL Server component to SharePoint listens on a non-default port
- `SP-2019-7.2` [other] Ensure the SafeControls list is set to the minimum set of controls needed

### Palo Alto PAN-OS - 31

- `PANOS-1.1.3` [console-only] Ensure 'Enable Log on High DP Load' is enabled
- `PANOS-1.2.5` [other] Ensure valid certificate is set for browser-based administrator interface
- `PANOS-1.3.7` [device-set] Ensure 'Required Password Change Period' is less than or equal to 90 days
- `PANOS-1.6.3` [other] Ensure that the Certificate Securing Remote Access VPNs is Valid
- `PANOS-1.7.1` [other] Enabling Post-Quantum (PQ) on IKEv2 VPNs
- `PANOS-2.1` [other] Ensure that IP addresses are mapped to usernames
- `PANOS-2.3` [service] Ensure that User-ID is only enabled for internal trusted interfaces
- `PANOS-2.4` [device-set] Ensure that 'Include/Exclude Networks' is used if User-ID is enabled
- `PANOS-2.5` [service] Ensure that the User-ID Agent has minimal permissions if User-ID is enabled
- `PANOS-2.6` [gpo] Ensure that the User-ID service account does not have interactive logon rights
- `PANOS-2.7` [other] Ensure remote access capabilities for the User-ID service account are forbidden
- `PANOS-2.8` [other] Ensure that security policies restrict User-ID Agent traffic from crossing into untrusted zones
- `PANOS-3.3` [device-set] Ensure 'Passive Link State' and 'Preemptive' are configured appropriately
- `PANOS-5.1` [console-only] Ensure that WildFire file size upload limits are maximized
- `PANOS-5.2` [other] Ensure a WildFire Analysis profile is enabled for all security policies
- `PANOS-5.4` [console-only] Ensure all WildFire session information settings are enabled
- `PANOS-5.5` [device-set] Ensure alerts are enabled for malicious files detected by WildFire
- `PANOS-5.7` [other] Choosing Wildfire public cloud region
- `PANOS-6.2` [other] Ensure a secure antivirus profile is applied to all relevant security policies
- `PANOS-6.5` [other] Ensure a secure anti-spyware profile is applied to all security policies permitting traffic to the Internet
- `PANOS-6.7` [other] Ensure a secure Vulnerability Protection Profile is applied to all security rules allowing traffic to the Internet
- `PANOS-6.8` [console-only] Ensure that PAN-DB URL Filtering is used
- `PANOS-6.10` [other] Ensure that access to every URL is logged
- `PANOS-6.12` [other] Ensure secure URL filtering is enabled for all security policies allowing traffic to the Internet
- `PANOS-6.14` [other] Ensure a secure Data Filtering profile is applied to all security policies allowing traffic to the Internet
- `PANOS-6.20` [device-set] Ensure that 'Wildfire Inline ML Action' on antivirus profiles are set to reset-both on all decoders
- `PANOS-6.25` [device-set] Ensure that 'DNS Policies' is configured on Anti-Spyware profiles if 'DNS Security' license is available
- `PANOS-7.3` [other] Ensure 'Security Policy' denying any/all traffic to/from IP addresses on Trusted Threat Intelligence is configured
- `PANOS-7.4` [other] Ensure that logging is enabled on built-in default security policies
- `PANOS-8.2` [other] Ensure 'SSL Inbound Inspection' is required for all untrusted traffic destined for servers using TLS
- `PANOS-8.3` [other] Ensure that the Certificate used for Decryption is Trusted

### Juniper Junos - 30

- `JUNOS-1.1` [other] Ensure Device is running Current Junos Software
- `JUNOS-1.2` [other] Ensure End of Life JUNOS Devices are not used
- `JUNOS-1.3` [hardware] Ensure device is physically secured
- `JUNOS-1.4` [device-set] Ensure configuration is backed up on a regular schedule
- `JUNOS-1.5` [other] Ensure backup data is stored and transferred securely
- `JUNOS-1.6` [shell.file] Ensure maximum RAM is installed
- `JUNOS-1.7` [policy] Ensure logging data is monitored
- `JUNOS-1.8` [other] Ensure Retired JUNOS Devices are Disposed of Securely
- `JUNOS-2.1` [other] Ensure "Protect RE" Firewall Filter is set for inbound traffic to the Routing Engine
- `JUNOS-2.2` [other] Ensure "Protect RE" Firewall Filter includes explicit terms for all Management Services
- `JUNOS-2.3` [service] Ensure "Protect RE" firewall filter includes Rate-Limiting for Management Services
- `JUNOS-2.4` [other] Ensure "Protect RE" Firewall Filter includes explicit terms for all Protocols
- `JUNOS-2.5` [other] Ensure "Protect RE" Firewall Filter includes Flood Attack Protection terms
- `JUNOS-2.6` [other] Ensure firewall filters contain explicit deny and log term
- `JUNOS-2.7` [other] Ensure internal sources are blocked on external networks
- `JUNOS-3.3` [device-set] Ensure unused interfaces are set to disable
- `JUNOS-3.6` [device-set] Ensure ICMP Redirects are set to disabled (on all untrusted IPv4 networks)
- `JUNOS-3.7` [device-set] Ensure ICMP Redirects are set to disabled (on all untrusted IPv6 networks)
- `JUNOS-4.1.2` [other] Ensure peer authentication is set to IPSEC SA
- `JUNOS-4.1.4` [other] Ensure Bogon Filtering is set (where EBGP is used)
- `JUNOS-4.1.5` [other] Ensure Ingress Filtering is set for EBGP peers
- `JUNOS-4.1.6` [device-set] Ensure RPKI is set for Origin Validation of EBGP peers
- `JUNOS-4.12.1` [device-set] Ensure LLDP is Disabled if not Required
- `JUNOS-4.12.2` [device-set] Ensure LLDP-MED is Disabled if not Required
- `JUNOS-6.4.2` [policy] Ensure Diagnostic Port Authentication uses a complex password
- `JUNOS-6.6.14` [other] Ensure Multi-Factor is used with External AAA
- `JUNOS-6.8.3` [other] Ensure a Different Shared Secret is Set for each External AAA Server
- `JUNOS-6.9.2` [other] Ensure Root Password is Unique
- `JUNOS-6.10.1.1` [other] Ensure SSH Service is Configured if Remote CLI is Required
- `JUNOS-6.10.1.13` [policy] Ensure SSH Key Authentication is Disabled

### Sophos Firewall - 27

- `SOPHOS-1.1.3` [console-only] Ensure NTP servers are configured appropriately
- `SOPHOS-1.1.4` [other] Ensure SSL server certificate for remote SSL VPN is configured correctly
- `SOPHOS-1.1.7` [other] Ensure valid certificate is set for web browser used to access Webadmin interface
- `SOPHOS-1.1.8` [console-only] Ensure MFA for Web console access and remote access VPN
- `SOPHOS-1.1.9` [other] Ensure MFA for default admin
- `SOPHOS-1.2.2` [console-only] Ensure notification is configured to send system and security events
- `SOPHOS-2.1` [sql.grant] Ensure Firewall rules are configured to identify users before authorizing access
- `SOPHOS-2.2` [console-only] Ensure Encrypted connection is used in connecting external Active Directory and other authentication servers
- `SOPHOS-3.1` [console-only] Ensure "Fully Synchronized" High Availability peer is configured
- `SOPHOS-3.4` [policy] Ensure Sophos Firewall takes encrypted backup of the configuration and send to destination
- `SOPHOS-3.5` [console-only] Ensure No Expired Subscription Licenses
- `SOPHOS-3.6` [other] Ensure Site-to-Site IPSec VPN is not configured with "Aggressive Mode"
- `SOPHOS-4.3` [other] Ensure Zero-day protection is enabled for Email Protection and set to MTA mode
- `SOPHOS-4.4` [other] Ensure Synchronized Security Heartbeat is enforced on Firewall Rules
- `SOPHOS-4.5` [other] Ensure MDR Threat Feeds is enabled
- `SOPHOS-4.6` [other] Ensure Third-party Threat Feeds is enabled
- `SOPHOS-4.7` [console-only] Ensure NDR Essentials is enabled and configured
- `SOPHOS-5.1` [other] Ensure Web Policy is configured to block inappropriate URLs, Malware and content
- `SOPHOS-5.2` [policy] Ensure SSL/TLS inspection rules is enabled to all relevant firewall policies
- `SOPHOS-5.3` [other] Ensure Application filter is set to block high risk (Risk Level 4 and 5) applications
- `SOPHOS-5.5` [policy] Ensure Web Application Firewall (WAF) is configured with appropriate protection policies
- `SOPHOS-5.6` [other] Ensure Email protection is configured with appropriate protection policies
- `SOPHOS-5.7` [other] Ensure DoS & Spoof Protection is enabled with the appropriate settings
- `SOPHOS-5.8` [other] Ensure Firewall Rules with SMB, Netbios, RDP and other unencrypted protocols should not be allowed
- `SOPHOS-5.9` [other] Ensure Wireless Protection is configured with secure configuration
- `SOPHOS-5.11` [console-only] Ensure a Optimal Firewall health check score
- `SOPHOS-5.12` [console-only] Ensure Sophos DNS protection is configured

### MySQL - 25

- `MYSQL-1.1` [other] Place Databases on Non-System Partitions
- `MYSQL-1.7` [other] Ensure MySQL is Run Under a Sandbox Environment
- `MYSQL-2.1.1` [policy] Backup Policy in Place
- `MYSQL-2.1.2` [other] Verify Backups are Good
- `MYSQL-2.1.3` [other] Secure Backup Credentials
- `MYSQL-2.1.4` [other] The Backups Should Be Properly Secured
- `MYSQL-2.1.6` [policy] Disaster Recovery (DR) Plan
- `MYSQL-2.1.7` [other] Backup of Configuration and Related Files
- `MYSQL-2.3` [other] Dedicate the Machine Running MySQL
- `MYSQL-2.4` [other] Do Not Specify Passwords in the Command Line
- `MYSQL-2.5` [other] Do Not Reuse Usernames
- `MYSQL-2.6` [other] Ensure Non-Default, Unique Cryptographic Material is in Use
- `MYSQL-2.10` [sql.user] Use Dual Passwords to Enable Higher Frequency Password Rotation
- `MYSQL-2.13` [other] Ensure Socket Peer-Credential Authentication is Used Appropriately
- `MYSQL-2.19` [other] Ensure FIPS 140-3 OpenSSL Cryptography Is Used
- `MYSQL-4.1` [other] Ensure the Latest Security Patches are Applied
- `MYSQL-5.10` [other] Securely Define Stored Procedures and Functions DEFINER and INVOKER
- `MYSQL-6.5` [policy] Ensure Audit Filters Capture Connection Attempts
- `MYSQL-7.8` [other] Ensure 'caching_sha2_password' uses and enforces 'PBKDF2-SHA512' password storage
- `MYSQL-7.10` [policy] Ensure Dynamic Data Masking is configured for sensitive columns
- `MYSQL-7.11` [other] Ensure Multifactor Authentication is Required for Administrative and Other Designated Accounts
- `MYSQL-7.12` [other] Ensure WebAuthn is Used for Phishing-Resistant Authentication Where Required
- `MYSQL-9.1` [other] Ensure Replication Traffic is Secured
- `MYSQL-10.1` [other] Ensure All Group Replication Traffic is Secured
- `MYSQL-10.2` [device-set] Allowlist Approved Servers Belonging to a MySQL InnoDB Cluster

### PostgreSQL - 23

- `PG-1.1` [shell.file] Ensure packages are obtained from authorized repositories
- `PG-1.2` [other] Install only required packages
- `PG-1.5` [other] Ensure the Latest Security Patches are Applied
- `PG-2.1` [device-set] Ensure the file permissions mask is correct
- `PG-2.4` [other] Ensure Passwords are Not Stored in the service file
- `PG-4.1` [other] Ensure Interactive Login is Disabled
- `PG-4.2` [other] Ensure sudo is configured correctly
- `PG-4.6` [sql.grant] Ensure excessive DML privileges are revoked
- `PG-4.7` [other] Ensure Row Level Security (RLS) is configured correctly
- `PG-4.9` [other] Make use of predefined roles
- `PG-5.1` [other] Do Not Specify Passwords in the Command Line
- `PG-5.3` [other] Ensure login via 'local' UNIX Domain Socket is configured correctly
- `PG-5.4` [other] Ensure login via 'host' TCP/IP Socket is configured correctly
- `PG-5.6` [other] Ensure Password Complexity is configured
- `PG-6.1` [policy] Understanding attack vectors and runtime parameters
- `PG-6.3` [policy] Ensure 'Postmaster' Runtime Parameters are Configured
- `PG-6.4` [policy] Ensure 'SIGHUP' Runtime Parameters are Configured
- `PG-6.5` [policy] Ensure 'Superuser' Runtime Parameters are Configured
- `PG-6.6` [policy] Ensure 'User' Runtime Parameters are Configured
- `PG-7.3` [policy] Ensure base backups are configured and functional
- `PG-7.5` [other] Ensure streaming replication parameters are configured correctly
- `PG-8.1` [other] Ensure PostgreSQL subdirectory locations are outside the data cluster
- `PG-8.3` [policy] Ensure miscellaneous configuration settings are correct

### MariaDB - 20

- `MDB-1.1` [other] Place Databases on Non-System Partitions
- `MDB-1.7` [other] Ensure MariaDB is Run Under a Sandbox Environment
- `MDB-2.1.1` [policy] Backup Policy in Place
- `MDB-2.1.2` [policy] Verify Backups are Good
- `MDB-2.1.3` [other] Secure Backup Credentials
- `MDB-2.1.4` [other] The Backups Should be Properly Secured
- `MDB-2.1.6` [policy] Disaster Recovery (DR) Plan
- `MDB-2.1.7` [other] Backup of Configuration and Related Files
- `MDB-2.2` [other] Dedicate the Machine Running MariaDB
- `MDB-2.3` [other] Do Not Specify Passwords in the Command Line
- `MDB-2.4` [other] Do Not Reuse Usernames
- `MDB-2.5` [other] Ensure Non-Default, Unique Cryptographic Material is in Use
- `MDB-2.8` [other] Ensure Socket Peer-Credential Authentication is Used Appropriately
- `MDB-4.1` [upgrade] Ensure the Latest Security Patches are Applied
- `MDB-5.10` [other] Securely Define Stored Procedures and Functions DEFINER and INVOKER
- `MDB-7.7` [shell.file] Prevent Password Reuse
- `MDB-8.3` [device-set] Set Maximum Connection Limits for Server and per User
- `MDB-9.1` [sql.change-master] Ensure Replication Traffic is Secured
- `MDB-9.4` [policy] Ensure only approved ciphers are used for Replication
- `MDB-9.5` [other] Ensure mutual TLS is enabled

### F5 BIG-IP - 17

- `BIGIP-1.1.2` [device-set] Ensure default password of admin is not used
- `BIGIP-2.2` [device-set] Ensure redundant remote authentication servers are configured
- `BIGIP-2.3` [config-key] Ensure that "Fallback to local" option is disabled for Remote Authentication Settings
- `BIGIP-4.1` [console-only] Ensure Prelogin 'Login Banner' is set
- `BIGIP-4.3` [console-only] Ensure 'Idle timeout' is less than or equal to 10 minutes for tmsh sessions
- `BIGIP-4.4` [device-set] Ensure 'Idle timeout' is less than or equal to 10 minutes for serial console sessions
- `BIGIP-4.5` [device-set] Ensure minimum SSH Encryption algorithm is set to aes128-cbc
- `BIGIP-4.6` [device-set] Ensure to set SSH MAC algorithm to hmac-sha2-256
- `BIGIP-4.7` [device-set] Ensure to set Strong SSH KEY Exchange algorithm
- `BIGIP-4.8` [other] Ensure access SSH to CLI interface is restricted to needed IP addresses only
- `BIGIP-5.1` [device-set] Ensure redundant NTP servers are configured appropriately
- `BIGIP-5.2` [device-set] Ensure to exclude inode information from ETags HTTP Header
- `BIGIP-6.1` [device-set] Ensure that SNMP access is allowed to trusted agents IPs only
- `BIGIP-6.2` [device-set] Ensure minimum SNMP version is set to V3 for agent access
- `BIGIP-6.3` [policy] Ensure to lockdown access logs to Administrator, Resource Administrator and Auditor
- `BIGIP-6.4` [console-only] Ensure that audit logging for "MCP, tmsh and GUI" is set to enabled
- `BIGIP-6.5` [other] Ensure that Remote Syslog Servers are configured

### vCenter - 16

- `VC-1.2` [policy] The appliance shell is not left enabled
- `VC-2.3` [other] The appliance has a firewall policy
- `VC-5.1` [policy] The SSO password policy is configured
- `VC-5.2` [other] Administrators use named accounts
- `VC-8.1` [device-set] A backup of the appliance is configured
- `VC-8.2` [policy] Software updates are applied on a schedule
- `VC-2.4` [other] The VAMI interface is reachable only from the management network
- `VC-2.5` [policy] SSH is disabled when it is not needed
- `VC-2.6` [hardware] The DCUI is restricted
- `VC-3.4` [other] Logs are kept long enough to investigate
- `VC-5.3` [device-set] The SSO password policy meets the organisation's rule
- `VC-5.4` [other] SSO accounts are not shared
- `VC-5.5` [other] A second identity source is configured for administrators
- `VC-7.3` [policy] The scheduled tasks on the appliance are known
- `VC-8.3` [device-set] The appliance is backed up on a schedule
- `VC-8.4` [policy] The update level is current

### Nginx - 15

- `NGINX-1.1.1` [shell.file] Ensure NGINX is installed
- `NGINX-1.2.1` [shell.file] Ensure package manager repositories are properly configured
- `NGINX-1.2.2` [device-set] Ensure the latest software package is installed
- `NGINX-2.1.1` [other] Ensure only required modules are installed
- `NGINX-2.2.1` [device-set] Ensure that NGINX is run using a non-privileged, dedicated service account
- `NGINX-2.4.1` [policy] Ensure NGINX only listens for network connections on authorized ports
- `NGINX-2.5.3` [other] Ensure hidden file serving is disabled
- `NGINX-3.1` [other] Ensure detailed logging is enabled
- `NGINX-4.1.1` [other] Ensure HTTP is redirected to HTTPS
- `NGINX-4.1.2` [other] Ensure a trusted certificate and trust chain is installed
- `NGINX-4.1.5` [other] Disable weak ciphers
- `NGINX-4.1.9` [other] Ensure upstream server traffic is authenticated with a client certificate
- `NGINX-4.1.10` [other] Ensure the upstream traffic server certificate is trusted
- `NGINX-5.1.1` [other] Ensure allow and deny filters limit access to specific IP addresses
- `NGINX-5.1.2` [other] Ensure only approved HTTP methods are allowed

### Cisco NX-OS - 38

- `NXOS-1.2.1` [other] Restrict Access to VTY Sessions
- `NXOS-1.2.2` [other] Configure IP Blocking on Failed Logins
- `NXOS-1.4.2` [other] Configure Password Encryption
- `NXOS-1.5.3` [other] Configure Netflow on Strategic Ports
- `NXOS-1.5.4` [other] Configure Logging Timestamps
- `NXOS-1.6.1` [other] Configure at least 2 external NTP Servers
- `NXOS-1.6.3` [other] If a Local Time Zone is used, Configure Daylight Savings
- `NXOS-1.6.4` [other] Configure NTP Authentication
- `NXOS-1.7.3` [other] Set SSH Key Modulus Length
- `NXOS-1.8.1` [other] Enable FIPS Mode
- `NXOS-1.9.3` [other] Configure source interface for SNMP Traps
- `NXOS-1.9.4` [other] Ensure Read Write privileges are not configured for SNMP
- `NXOS-1.10` [other] Use a Dedicated "mgmt" Interface and VRF for Administrative Functions
- `NXOS-2.1.1` [policy] Configure Control Plane Policing
- `NXOS-3.1.1.1` [other] Configure EIGRP Authentication on all EIGRP Routing Devices
- `NXOS-3.1.1.2` [other] Configure EIGRP Passive interfaces for interfaces that do not have peers
- `NXOS-3.1.1.3` [other] Configure EIGRP log-adjacency-changes
- `NXOS-3.1.2.1` [other] Configure BGP to Log Neighbor Changes
- `NXOS-3.1.2.2` [other] If Possible, Limit the BGP Routes Accepted from Peers
- `NXOS-3.1.2.3` [other] Configure BGP Authentication
- `NXOS-3.1.3.1` [other] Set Interfaces with no Peers to Passive-Interface
- `NXOS-3.1.3.2` [other] Authenticate OSPF peers with MD5 authentication keys
- `NXOS-3.1.3.3` [other] Log OSPF Adjacency Changes
- `NXOS-3.1.4.1` [other] If VLAN interfaces have IP addresses, configure anti spoofing / ingress filtering
- `NXOS-3.1.4.2` [device-set] Create and use a single Loopback Address for Routing Protocol Peering
- `NXOS-3.1.4.3` [other] Use Unicast Routing Protocols Only
- `NXOS-3.1.4.4` [other] Configure HSRP protections
- `NXOS-3.2.1.1` [policy] Configure RA Guard
- `NXOS-3.2.4` [other] Disable IP Directed Broadcasts on all Layer 3 Interfaces
- `NXOS-3.3.1` [other] Configure DHCP Trust
- `NXOS-3.3.2` [other] Configure Storm Control
- `NXOS-3.4.1` [other] Configure LLDP
- `NXOS-3.4.2` [other] Configure CDP
- `NXOS-3.5.1` [device-set] Basic Fiber Channel Configuration
- `NXOS-3.5.2` [other] Configure FCoE Zoning
- `NXOS-4.1` [policy] Configure Local Configuration Backup Schedule
- `NXOS-4.2` [policy] Configure a Remote Backup Schedule
- `NXOS-4.3` [other] Configure Alerts on all Configuration Changes

### Kubernetes - 13

- `K8S-1.2.20` [other] Ensure that the --request-timeout argument is set as appropriate
- `K8S-2.7` [other] Ensure that a unique Certificate Authority is used for etcd
- `K8S-3.1.1` [other] Client certificate authentication should not be used for users
- `K8S-3.1.2` [service] Service account token authentication should not be used for users
- `K8S-3.1.3` [other] Bootstrap token authentication should not be used for users
- `K8S-3.2.2` [other] Ensure that the audit policy covers key security concerns
- `K8S-4.2.8` [device-set] Ensure that the eventRecordQPS argument is set to a level which ensures appropriate event capture
- `K8S-5.1.6` [device-set] Ensure that Service Account Tokens are only mounted where necessary
- `K8S-5.1.7` [other] Avoid use of system:masters group
- `K8S-5.3.1` [other] Ensure that the CNI in use supports Network Policies
- `K8S-5.4.2` [other] Consider external secret storage
- `K8S-5.5.1` [policy] Configure Image Provenance using ImagePolicyWebhook admission controller
- `K8S-5.7.1` [other] Create administrative boundaries between resources using namespaces

### Oracle - 11

- `ORA-1.1` [other] Ensure That Appropriate Version/Patches For Oracle Software Are Installed
- `ORA-PARAM-UNDERSCORE` [policy] Review Undocumented (Underscore) Parameters Not Set To 'DEFAULT' Values
- `ORA-3.6` [policy] Ensure 'PASSWORD_VERIFY_FUNCTION' Is Configured Correctly
- `ORA-4.3` [policy] Review The Users Created Through Real Application Security
- `ORA-CDB-SCHEMA-PRIVS` [sql.revoke] Ensure 'CDB_SCHEMA_PRIVS' Does Not Have Unauthorized Privileges
- `ORA-6.5.1` [sql.revoke] Ensure 'DBA_COL_PRIVS' Is Revoked from Unauthorized 'GRANTEE'
- `ORA-6.7.1` [sql.revoke] Ensure Custom Java Privileges Are Revoked from Unauthorized 'GRANTEE'
- `ORA-6.8.2` [policy] Review Directory Objects Privileges
- `ORA-6.8.3` [policy] Review External Tables With Preprocessor
- `ORA-6.8.4` [policy] Review External Tables
- `ORA-PATCHES` [other] Ensure the Appropriate Version/Patches for Oracle Software Is Installed

### DNS Server - 8

- `DNS-PR-1` [other] Ensure the DNS architecture (primary, secondaries, hidden primary, forwarders) is documented
- `DNS-PR-2` [other] Ensure authoritative primary and secondary servers are on separate network segments and sites
- `DNS-PR-3` [other] Ensure internal and external zones are served by separate DNS servers
- `DNS-PR-4` [other] Ensure servers authoritative for external zones do not offer recursion to the internet
- `DNS-PR-5` [other] Ensure the DNSSEC key-signing key private material is protected and its handling documented
- `DNS-PR-6` [policy] Ensure zone records are reviewed for stale, unauthorised or out-of-zone records
- `DNS-PR-7` [policy] Ensure DNS administrators are a documented, minimal group and their changes are reviewed
- `DNS-PR-8` [service] Ensure the DNS server's availability is monitored and alerts reach the administrators

### Cisco IOS XR - 19

- `IOSXR-1.1.5` Local users, groups and tasks
- `IOSXR-1.2.2` Set 'modulus' to greater than or equal to 2048 for 'crypto key generate rsa'
- `IOSXR-1.3.1` Disable CDP
- `IOSXR-1.3.2` Disable TCP and UDP small servers
- `IOSXR-1.4.3` Set 'logging console critical'
- `IOSXR-1.5.3` Do not set 'RW' for any 'snmp-server community'
- `IOSXR-1.5.4` Set the ACL for each 'snmp-server community'
- `IOSXR-1.5.5` Set 'snmp-server host' when using SNMP
- `IOSXR-1.6.2` Restrict VTY Access
- `IOSXR-1.8.1` Enable AES Password Encryption
- `IOSXR-1.8.2` Set username secret for all local users
- `IOSXR-1.8.3` Configure a Password Policy
- `IOSXR-2.1.3.1` Authentication (BGP)
- `IOSXR-2.2.1.1` Set 'ntp authenticate'
- `IOSXR-2.2.1.2` Set 'ntp authentication-key'
- `IOSXR-2.2.1.3` Set the 'ntp trusted-key'
- `IOSXR-2.2.1.4` Set 'key' for each 'ntp server'
- `IOSXR-2.2.2` Set 'ip address' for 'ntp server'
- `IOSXR-3.1` URPF

### Check Point Gaia - 8

- `GAIA-1.2` [other] No default administrative credentials
- `GAIA-2.4` [policy] Management access is limited to known networks
- `GAIA-7.1` [other] Unused interfaces are disabled
- `GAIA-8.1` [policy] Software updates are applied on a schedule
- `GAIA-3.7` [other] Multi-factor authentication is required
- `GAIA-7.2` [other] The management interface is on a dedicated network
- `GAIA-7.3` [policy] Anti-spoofing is enabled on external interfaces
- `GAIA-8.3` [policy] The hotfix level is current

### MikroTik - 8

- `MIKROTIK-1.2` [device-set] The default administrative password was changed
- `MIKROTIK-3.1` [other] Users have only the group they need
- `MIKROTIK-5.2` [other] SNMPv3 is configured when SNMP is enabled
- `MIKROTIK-7.1` [other] Neighbor discovery is limited
- `MIKROTIK-7.2` [other] Unused interfaces are disabled
- `MIKROTIK-3.5` [service] A remote authentication server is configured
- `MIKROTIK-8.3` [other] The configuration is backed up off the device
- `MIKROTIK-8.4` [other] The package set is the one the device needs

### Redis - 6

- `REDIS-1.3` [other] Redis runs under a dedicated service account
- `REDIS-2.3` [other] The port is reachable only from trusted networks
- `REDIS-2.4` [device-set] A unix socket serves local clients
- `REDIS-4.4` [sql.grant] KEYS is not granted to untrusted users
- `REDIS-5.2` [device-set] Logs are kept (logfile or the journal)
- `REDIS-5.3` [other] Persistence is a deliberate choice

### DHCP Server - 5

- `DHCP-PR-1` [other] Ensure the DHCP server is bound only to the interfaces of the networks it serves
- `DHCP-PR-2` [other] Ensure switches block DHCP offers from unauthorised servers (DHCP snooping)
- `DHCP-PR-3` [policy] Ensure scope options (DNS servers, router, domain) point only to authorised infrastructure
- `DHCP-PR-4` [policy] Ensure DHCP configuration is exported and kept off the server
- `DHCP-PR-5` [other] Ensure the DHCP audit logs are collected centrally and reviewed

### Huawei VRP - 5

- `HUAWEI-1.2` [other] No default administrative credentials
- `HUAWEI-3.4` [device-set] Accounts have only the privilege they need
- `HUAWEI-7.2` [other] Unused interfaces are shutdown
- `HUAWEI-8.2` [other] The configuration is backed up off the device
- `HUAWEI-8.3` [other] The software release is supported

### H3C - 5

- `H3C-1.2` [other] No default administrative credentials
- `H3C-3.4` [device-set] Accounts have only the privilege they need
- `H3C-7.2` [other] Unused interfaces are shutdown
- `H3C-8.2` [other] The configuration is backed up off the device
- `H3C-8.3` [other] The software release is supported

### IIS - 4

- `IIS-1.1` [hardware] Ensure 'Web content' is on non-system partition
- `IIS-2.1` [other] Ensure 'global authorization rule' is set to restrict access
- `IIS-2.2` [other] Ensure access to sensitive site features is restricted to authenticated principals only
- `IIS-5.2` [other] Ensure Advanced IIS logging is enabled

### Exchange - 4

- `EXCH-1.5` [other] Ensure 'Spam quarantine mailbox exists' is set to '<SmtpAddress>'
- `EXCH-1.7` [other] Ensure 'Nonexistent recipients' is set to 'True'
- `EXCH-2.4.3` [other] Ensure 'Receive connector' is set to 'TLS'
- `EXCH16-3.2` [other] Set 'Require Client Certificates' to 'Required'

### pfSense - 4

- `PFSENSE-1.6` [console-only] Ensure IPv6 is disabled if not used
- `PFSENSE-3.4` [other] Ensure default password of admin is changed
- `PFSENSE-4.1.4` [policy] Ensure there are no unused policies
- `PFSENSE-4.1.6` [other] Ensure ICMP requests are securely configured

### Active Directory - 2

- `AD-CIS-18.6.14.1` [policy] Ensure 'Hardened UNC Paths' is set to 'Enabled, with "Require Mutual Authentication", "Require Integrity", and "Require Privacy" set for all NETLOGON and SYSVOL shares'
- `AD-CIS-19.7.8.5` [gpo] Ensure 'Turn off Spotlight collection on Desktop' is set to 'Enabled'
