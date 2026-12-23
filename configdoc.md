# IoX Logger Configuration

## Required Permission

IoX Logger requires direct access to IoX in order to discover nodes and read their values.

On this Configuration page, enable:

**Allow Unrestricted ISY Access by Node Server**

This permission is required. Without it, IoX Logger cannot retrieve the IoX node catalog or log node values.

After enabling the permission, restart IoX Logger if it is already running.

## Web Interface

Once IoX Logger is running, open the web interface at:

    http://<eisy-ip-address>:8765

Replace `<eisy-ip-address>` with the IP address of your eisy.

For example:

    https://192.168.1.100:8765

The web interface uses HTTPS and administrator authentication and is intended for use on your local network.

## Creating a Logger

From the web interface:

1. Select an IoX source.
2. Select a node.
3. Select the value/driver to log.
4. Choose either On Change or Fixed Interval logging.
5. Create the logger.

For variables, choose IoX / Integer Variables or IoX / State Variables as the source, select the variable by name, and choose Value. On Change for nodes and variables uses native IoX events when the authenticated program-history subscription is ready; otherwise it polls every five seconds. Fixed intervals use REST polling.

Native IoX credentials are required for real-time event logging. Without credentials or during a subscription outage, On Change logging uses approximately five-second polling. Event-based logging resumes automatically after reconnection. Intermediate changes between polls cannot be captured during fallback.

Plugin source names are automatically inferred from node metadata, with slot numbers retained when a descriptive name cannot be determined.

Historical data can then be graphed or downloaded as CSV.

## Program Save Count

The IoX Logger controller node displays a persistent Program Save Count.

The count increases when IoX reports a program configuration save.
It can be used in IoX automation programs and reset using the
Reset Save Count command.

Native IoX credentials and an active event subscription are required.
Saves occurring during plugin downtime, disconnection, or subscription
initialization are not counted. Initialization may take approximately
30–60 seconds after startup.

The counter is independent of program execution history and its
retention settings.

## Configuration Change Tracking

The IoX Logger controller node provides persistent configuration
change flags for the following categories:

- Programs
- Devices
- Scenes
- Folders
- Variables
- System Settings
- Network Resources
- Custom Notifications

The global Configuration Changed flag becomes True whenever any
individual category is marked as changed.

All flags remain True until cleared using the Reset Configuration
Flags command. They persist across plugin restarts and system reboots
and are independent of the Program Save Count.

Configuration events require native IoX credentials and an active
event subscription. Events occurring during downtime, disconnection,
or subscription initialization may be missed. Network resource
changes are detected separately by comparing configuration signatures.

Use the global flag in IoX automation programs to initiate an
automatic system backup after configuration changes. Reset the flags
after confirming a successful backup, provided no additional
configuration changes occurred during the backup.
