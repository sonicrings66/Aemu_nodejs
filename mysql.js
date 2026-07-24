// ai_created/mysql.js
// MySQL connection setup
const mysql = require('mysql2');

const pool = mysql.createPool({
  host: 'host name/address', // update as needed
  user: 'username',
  password: 'password',
  database: 'database name',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

module.exports = pool.promise();
