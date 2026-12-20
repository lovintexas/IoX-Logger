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
- HTTPS and administrator authentication

## Program Save Count

The IoX Logger controller node displays the cumulative Program Save
Count, which can be used in IoX automation programs.

The count persists across plugin restarts and system reboots.
Use the Reset Save Count command to reset it to zero.

Counting requires native IoX credentials and an active event
subscription. Saves occurring during downtime, disconnection,
or subscription initialization are not counted.

## Storage

Logger CSV data is stored in the plugin's local data directory.
CSV files are automatically rotated as storage limits are reached.

Program execution history and the program save counter are stored
in separate persistent SQLite databases.

## IoX Access

This plugin requires unrestricted IoX access to discover and read
node and variable values.

Native IoX credentials are required for real-time event monitoring.

## Documentation

https://lovintexas.github.io/IoX-Logger/
