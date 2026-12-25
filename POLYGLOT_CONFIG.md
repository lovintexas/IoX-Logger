# IoX Logger

IoX Logger records IoX node values, variables, program executions,
and program configuration saves.

## Web Interface

After the plugin starts, open:

https://<eisy-ip-address>:8765

Replace `<eisy-ip-address>` with the IP address of your eisy.

## Features

- Log native IoX nodes and plugin node values
- Log integer and state variables
- Native event-based on-change logging
- Fixed-interval logging
- Enable, disable, and edit individual loggers
- Graph recorded values
- Download CSV data
- Automatic CSV rotation and storage management
- Searchable program THEN and ELSE execution history
- Configurable program history retention
- Persistent Program Save Count
- Reset Save Count command
- Persistent configuration change flags
- Reset Configuration Flags command
- HTTPS and administrator authentication

## Program Save Count

The IoX Logger controller node displays the cumulative Program Save
Count, which can be used in IoX automation programs.

The count persists across plugin restarts and system reboots.
Use the Reset Save Count command to reset it to zero.

Counting requires native IoX credentials and an active event
subscription. Saves occurring during downtime, disconnection,
or subscription initialization are not counted.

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

## Storage

Logger CSV data is stored in the plugin's local data directory.
CSV files are automatically rotated as storage limits are reached.

Program execution history, the program save counter, and configuration change flags are stored
in separate persistent SQLite databases.

## IoX Access

This plugin requires unrestricted IoX access to discover and read
node and variable values.

Native IoX credentials are required for real-time event monitoring. Configure
them in the editor's Program Monitor section, save and restart the plugin.
The plugin Overview reports missing required access, first-time web setup
(including a single-use 15-minute code), and native credential or event
subscription problems. A clickable editor link remains in Configuration Help.

## Documentation

https://lovintexas.github.io/IoX-Logger/
