# IoX Logger

**Version 1.2.1**

IoX Logger is a plugin for Universal Devices IoX that records node values and program executions for historical analysis.

## Documentation

Full documentation and setup guide:

https://lovintexas.github.io/IoX-Logger/

## Features

### Node Logging
- Discover native IoX nodes and installed plugin nodes
- Automatically identify descriptive plugin source names across different node structures
- Record selected node and driver values
- Record integer and state variables by name, preserving precision
- On-change or fixed-interval logging
- Graph historical data
- Download CSV data
- Enable, disable, edit, and delete individual loggers
- Automatic CSV rotation and storage management

### Program Execution Logging
- Monitor IoX program THEN and ELSE executions
- Enable or disable program logging
- Store execution history in SQLite
- Configure automatic history retention (7–365 days)
- Search and sort execution history in the web interface
- Download program execution history as CSV
- Monitor all discovered IoX programs without modifying them

### Program Save Count
- Automatically count IoX program configuration saves using native IoX events.
- Display the cumulative count on the IoX Logger controller node.
- Use Program Save Count in IoX automation programs.
- Reset the counter using the Reset Save Count command.
- Preserve the count across plugin restarts and system reboots.
- Operate independently of program execution history retention.
- No additional configuration beyond existing native IoX credentials.

Counting requires an active IoX event subscription. Saves made while
the subscription is disconnected or initializing are not counted.
Normal program executions and enable/disable operations do not
increment the counter.

### Configuration Change Tracking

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

### Web Interface
- HTTPS on port 8765 with automatic HTTP-to-HTTPS redirection
- Administrator password protection
- First-time password setup with a short-lived code in the authenticated plugin Overview
- Actionable setup notifications and a clickable HTTPS Configuration Help link
- Session-based login and logout
- Password change and recovery
- Searchable program execution history

## Installation

Install **IoX Logger** from the Universal Devices Plugin Store.

### Required IoX Permission

IoX Logger requires direct access to IoX to discover nodes and read their values.

After installation:

1. Open the **IoX Logger** plugin.
2. Go to **Configuration**.
3. Enable **Allow Unrestricted ISY Access by Node Server**.
4. Restart the plugin if necessary.

## Web Interface

Open:

    https://<eisy-ip-address>:8765

For example:

    https://192.168.1.100:8765

The HTTPS certificate is locally generated and self-signed. Your browser may display a certificate warning.

On first use, open the clickable editor link in the plugin Overview notice and enter the one-time setup code to create an administrator password. The code expires after 15 minutes; restart the plugin for a new code. Subsequent visits require login. The setup notification clears after password creation, and the clickable editor link remains in Configuration Help.

Keep the web interface restricted to your trusted local network.

## Creating a Node Logger

1. Select an IoX source.
2. Select a node.
3. Select the value or driver.
4. Choose On Change or Fixed Interval logging.
5. Create the logger.

On Change for nodes and variables uses the native IoX event stream for real-time logging. Configure native IoX credentials in the web interface to enable event-based logging. If credentials are unavailable or the subscription is interrupted, logging falls back to approximately five-second REST polling. Real-time logging resumes automatically when the subscription recovers. Intermediate changes between polls cannot be captured during fallback. Fixed intervals use REST polling.

Plugin source names are inferred from available node metadata. If a descriptive name cannot be determined, the plugin slot number is displayed.

Historical values can be graphed or downloaded as CSV files.

## Program Logger

Program Logger monitors executions of IoX programs using the native IoX event stream.

### Credentials

Enter your **local IoX administrator credentials** in the Program Monitor section.

**Not Portal Credentials.**

These credentials are separate from the IoX Logger web interface password. Save them and restart IoX Logger. The setup warning clears after the event subscription connects. A connection warning after the initialization grace period indicates that the event subscription is unavailable, not necessarily that credentials are wrong.

### Configuration

- Enable or disable program logging.
- Select the retention period.
- Search and sort execution history.
- Download execution history as CSV.

Program history is stored locally in SQLite.

## Data Storage

Node logging uses automatically rotated CSV files.

Program execution history is stored in a separate SQLite database with configurable retention.

Configuration, credentials, and historical data are stored locally on the eisy.

## Requirements

- Universal Devices eisy running a compatible plugin environment
- IoX
- Unrestricted IoX access permission
- TCP port 8765 available
- Local IoX credentials for program monitoring

## License

MIT License
