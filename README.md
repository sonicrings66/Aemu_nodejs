# AEMU Node.js Server

This project is a Node.js implementation of an AEMU-style game server inspired by Mr Coldbird's AEMU architecture. It bundles a Kethen-based `aemu_postoffice.js` relay/postoffice component directly into the server, alongside a MySQL-backed game/product lookup layer.

## Overview

The server is structured around two main runtime pieces:

- `server.js` – the main AEMU protocol listener and game/session handler
- `aemu_postoffice.js` – the Kethen-derived relay/postoffice component integrated into this server for session forwarding, statistics, and status reporting

The project also includes:

- `mysql.js` – blank local MySQL connection setup file to be filled in with your database credentials, or replaced with a `.env`-based configuration flow
- `database_tables/psp_data.sql` – bundled MySQL schema/data dump used by the server
- `www/status.xml` – generated XML status output for the server

## Features

- AEMU-compatible login/connect/chat flow handling
- Group and game session tracking in memory
- Product ID / crosslink handling with MySQL-backed lookup support
- XML status generation for active users and game groups
- Integrated Kethen relay/postoffice socket forwarding support through `aemu_postoffice.js`
- Lightweight HTTP status endpoint for session inspection

## Project Structure

```text
.
├── server.js                   # Main AEMU server entry point
├── aemu_postoffice.js          # Relay/postoffice service module
├── mysql.js                    # Blank local MySQL connection template or `.env`-driven setup
├── database_tables/
│   └── psp_data.sql            # MySQL schema/data dump
├── package.json                # Node.js project metadata
└── www/
    └── status.xml              # Generated XML server status
```

## Default Ports

- `27312` – main AEMU server port
- `27313` – relay/postoffice listener port
- `27314` – HTTP status endpoint port

## Requirements

- Node.js
- MySQL server
- `mysql2` dependency

## Installation

1. Install dependencies:

```bash
npm install
```

2. Create or select the target MySQL database you want the server to use.

3. Open `mysql.js` and fill in the connection details for your local environment, or configure the same values through a `.env` file if you prefer environment-based secrets.

4. Import the bundled schema/data dump from `database_tables/psp_data.sql` into your MySQL database.

Example:

```bash
mysql -u your_user -p your_database < database_tables/psp_data.sql
```

5. Confirm the credentials you configured in `mysql.js` or your `.env` file match the database you imported.

## Running the Server

Start the service with:

```bash
node server.js
```

The server loads `aemu_postoffice.js` automatically via the `require()` call in `server.js`, so this is the recommended startup path. In other words, the Kethen postoffice is part of the same Node.js service rather than a separate external process.

## Notes

- `www/status.xml` is generated at runtime.
- The project is geared toward custom/private AEMU-style infrastructure and may require protocol-specific tuning depending on your client version.
- `mysql.js` is expected to be configured locally by the operator before the server is started, and a `.env`-based setup is also acceptable.

## License

This repository does not currently declare a license. Use it only in accordance with the relevant project and platform rules for your environment.
