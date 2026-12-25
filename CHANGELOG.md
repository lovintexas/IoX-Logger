# Changelog

All notable changes to IoX Logger will be documented in this file.

## 1.2.1

- Add conditional plugin Overview notices for missing unrestricted IoX API access, initial HTTPS editor setup, and native IoX credentials or unavailable event subscriptions.
- Publish the detected local HTTPS editor link in Configuration Help; combine the initial link and single-use 15-minute setup code in one notice, and clear it after password creation.
- Require the setup code for first-time password creation; preserve existing web passwords, native credentials, and logger history.
- Clear expired or revoked setup codes from notices and Configuration Help, and remove owned setup notices on orderly shutdown.
- Distinguish credential changes requiring restart from an event subscription outage; allow a 90-second connection grace period.
- Synchronize current version information in the documentation.

## 1.2.0

- Added persistent configuration change tracking for programs, devices, scenes, folders, variables, system settings, network resources, and custom notifications.
- Added a global Configuration Changed flag and eight individual category flags to the controller node.
- Added Reset Configuration Flags command.
- Support automated system backups triggered by configuration changes.
- Reuse native IoX events for event-based configuration change detection.
- Detect network resource changes using persistent configuration signatures.
- Suppress event-based configuration flags during subscription initialization.
- Preserve configuration flags across plugin restarts and system reboots.
- Store configuration flags independently of program execution history and Program Save Count.
- Grant system backup read access to the configuration flags database.
- Validated custom notification change detection using eisy UI.

## 1.1.7

- Fix native system backup permissions for IoX program credentials and TLS certificates on eisy and Polisy.
- Automatically repair missing backup ACLs on existing credentials and certificates.
- Preserve restricted access to sensitive files while allowing read-only access by the system backup service.
- Remove duplicate authentication and TLS module code.

## 1.1.6

- Added persistent Program Save Count using native IoX configuration change events.
- Added Program Save Count driver and Reset Save Count command to the controller node.
- Added duplicate configuration signature suppression.
- Preserve the counter across plugin restarts and system reboots.
- Store the counter independently of program execution history.
- Suppress counting during event subscription initialization.
- Added backup read permissions for the counter database.
- Fixed driver migration compatibility when upgrading existing controller nodes.
- No additional polling or elevated filesystem permissions required.

## 1.1.5

- Added integer and state variable logging with fixed intervals and native change events, with five-second polling fallback.
- Added native node property change events using IoX formatted values and timestamps, with five-second polling fallback.
- Reused existing graphs, CSV exports and storage limits.
- Discover variable names from IoX when opening the web interface.
- Improved automatic plugin source naming using controller nodes, primary node relationships, setup nodes and shared naming conventions.
- Automatically resume real-time logging when the native IoX event stream reconnects.
- Retain polling-based logging when native IoX credentials are unavailable or the event stream is disconnected.

## 1.1.4

- Fixed native eisy-ui system backup permissions for the program history SQLite database.
- Automatically grants the eisy-ui service read access to existing and newly created program history databases.
- Preserves backup read access when program history configuration files are replaced.

## 1.1.3

- Fixed compatibility with updated IoX firmware that omits the legacy Networking Module configuration field.
- Restored node catalog discovery and program monitoring after the firmware update.
- Fixed web interface crashes when node catalog initialization fails.
- Preserved administrator credentials and existing logger data.

## 1.1.2

- Added automatic HTTP-to-HTTPS redirection on port 8765.
- Added HTTP and HTTPS support on the same port.
- Kept protocol detection in worker threads to prevent browser connection delays.
- Preserved existing HTTPS authentication and logging functionality.

## 1.1.1

- Fixed HTTPS server becoming unresponsive when a client stalls during the TLS handshake.
- Moved TLS handshakes into separate worker threads with a five-second timeout.
- Fixed a startup race that could cause web requests to fail before the controller was initialized.
- Added clean HTTPS server shutdown and socket cleanup.
- Corrected the plugin-reported version number.

## 1.1.0

- Added automatic monitoring of IoX program THEN and ELSE executions using the native IoX event stream.
- Added searchable, sortable, paginated program execution history in the web interface.
- Added CSV export of program execution history.
- Added SQLite storage with configurable retention from 7 to 365 days.
- Added controls to enable and disable program logging.
- Added HTTPS with a locally generated self-signed certificate.
- Added administrator authentication, first-time password setup, password recovery, and session management.
- Added separate local IoX credential configuration for program monitoring.
- Preserved existing node logging, graphing, and CSV export functionality.

## 1.0.5

- Fixed an uninitialized variable error when retrieving node values.
- Fixed missing friendly driver names in PG3x plugins, including TimeData and OpenWeatherMap.
- Switched to cached IoX JSON profile definitions for driver labels and IDs.
- Improved driver discovery for offline PG3x devices.
- Removed duplicate profile-loading code and redundant REST requests.

## 1.0.4

- Fixed Value dropdowns for offline PG3x devices.
- Improved friendly property names for PG3x devices, including Smart Life / Tuya.
- Corrected property label handling for multiple device types within the same plugin.

## 1.0.3

- Modified logger deletion to also delete historical data.

## 1.0.2

- Added Configuration page help.
- Added instructions for enabling the required "Allow Unrestricted ISY Access by Node Server" permission.
- Configuration help is now displayed directly within the PG3x plugin Configuration page.

## 1.0.1

- Added installation and first-use documentation.
- Documented the required unrestricted IoX access permission.
- Added local web interface and security information.
- Added logger creation instructions.
- Cleaned up distribution files.

## 1.0.0

- Initial release.
- Native IoX and plugin node discovery.
- On-change logging.
- Fixed-interval logging.
- Historical graphing.
- CSV data export.
- Logger enable, disable, edit, and delete controls.
- Automatic data rotation and storage management.
