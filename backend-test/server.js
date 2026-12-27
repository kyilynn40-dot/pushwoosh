const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const multer = require("multer");
const { DatabaseSync } = require("node:sqlite");
const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");

const app = express();

if (process.env.NODE_ENV === "production") {
  app.set("trust proxy", 1);
}
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : null;
const UPLOAD_ROOT = DATA_DIR
  ? path.join(DATA_DIR, "uploads")
  : path.join(__dirname, "..", "uploads");

if (DATA_DIR) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const dbPath = DATA_DIR
  ? path.join(DATA_DIR, "test.db")
  : path.join(__dirname, "test.db");

const db = new DatabaseSync(dbPath);

// Database
db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
  )
`);

// Admin roles: kaung is the system Owner
const adminColumns = db.prepare("PRAGMA table_info(admins)").all();
if (!adminColumns.some(column => column.name === "role")) {
  db.exec("ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'");
}
db.prepare("UPDATE admins SET role = 'owner' WHERE username = ?").run("kaung");

// Admin invitation codes and per-admin user isolation.
const adminScopeColumns = db.prepare("PRAGMA table_info(admins)").all();

if (!adminScopeColumns.some(column => column.name === "invitation_code")) {
  db.exec("ALTER TABLE admins ADD COLUMN invitation_code TEXT");
}

if (!adminScopeColumns.some(column => column.name === "user_scope_enabled")) {
  db.exec("ALTER TABLE admins ADD COLUMN user_scope_enabled INTEGER NOT NULL DEFAULT 0");
}

db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_invitation_code ON admins(invitation_code) WHERE invitation_code IS NOT NULL");

// Link newly registered users to the Admin whose invitation code they used.
// Existing users remain unassigned and retain their current access behavior.
const registeredByColumns = db.prepare("PRAGMA table_info(users)").all();

if (!registeredByColumns.some(column => column.name === "registered_by_admin_id")) {
  db.exec("ALTER TABLE users ADD COLUMN registered_by_admin_id INTEGER");
}

db.exec("CREATE INDEX IF NOT EXISTS idx_users_registered_by_admin_id ON users(registered_by_admin_id)");


// Database-level protection for the Owner account
db.exec(`
  CREATE TRIGGER IF NOT EXISTS protect_owner_delete
  BEFORE DELETE ON admins
  WHEN OLD.role = 'owner'
  BEGIN
    SELECT RAISE(ABORT, 'Owner account cannot be deleted');
  END;

  CREATE TRIGGER IF NOT EXISTS protect_owner_role
  BEFORE UPDATE OF role ON admins
  WHEN OLD.role = 'owner' AND NEW.role != 'owner'
  BEGIN
    SELECT RAISE(ABORT, 'Owner role cannot be changed');
  END;

  CREATE TRIGGER IF NOT EXISTS protect_owner_username
  BEFORE UPDATE OF username ON admins
  WHEN OLD.role = 'owner' AND NEW.username != 'kaung'
  BEGIN
    SELECT RAISE(ABORT, 'Owner username cannot be changed');
  END;

  CREATE TRIGGER IF NOT EXISTS protect_other_owner_assignment
  BEFORE UPDATE OF role ON admins
  WHEN NEW.role = 'owner' AND NEW.username != 'kaung'
  BEGIN
    SELECT RAISE(ABORT, 'Only kaung can be Owner');
  END;
`);


// User accounts
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    phone TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    transaction_password_hash TEXT NOT NULL,
    gender TEXT,
    invite_code TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )
`);
// Add balance column if it does not exist
const inviteColumns = db.prepare("PRAGMA table_info(users)").all();

if (!inviteColumns.some(column => column.name === "my_invite_code")) {
  db.exec(`
    ALTER TABLE users
    ADD COLUMN my_invite_code TEXT
  `);
}

db.exec(`
  CREATE UNIQUE INDEX IF NOT EXISTS idx_users_my_invite_code
  ON users(my_invite_code)
`);
const userColumns = db.prepare("PRAGMA table_info(users)").all();

if (!userColumns.some(column => column.name === "balance")) {
  db.exec(`
    ALTER TABLE users
    ADD COLUMN balance REAL NOT NULL DEFAULT 5
  `);
}

// Special Lucky Bonus is separate from the main wallet balance
const bonusColumns = db.prepare("PRAGMA table_info(users)").all();
if (!bonusColumns.some(column => column.name === "special_lucky_bonus")) {
  db.exec("ALTER TABLE users ADD COLUMN special_lucky_bonus REAL NOT NULL DEFAULT 0");
}

 // Credit Score is managed separately for each user
const creditScoreColumns = db.prepare("PRAGMA table_info(users)").all();
if (!creditScoreColumns.some(column => column.name === "credit_score")) {
  db.exec("ALTER TABLE users ADD COLUMN credit_score REAL NOT NULL DEFAULT 100");
}
// Wallet address migration
const walletColumns = db.prepare("PRAGMA table_info(users)").all();
if (!walletColumns.some(column => column.name === "wallet_address")) {
  db.exec("ALTER TABLE users ADD COLUMN wallet_address TEXT NOT NULL DEFAULT ''");
}

// Admin balance-add transaction history
db.exec(`
  CREATE TABLE IF NOT EXISTS balance_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    amount REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'Success',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`);
db.exec("CREATE INDEX IF NOT EXISTS idx_balance_transactions_user_id_id ON balance_transactions(user_id, id)");

// Withdrawal requests
db.exec(`
  CREATE TABLE IF NOT EXISTS withdrawals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    wallet_address TEXT NOT NULL,
    amount REAL NOT NULL CHECK(amount >= 50),
    status TEXT NOT NULL DEFAULT 'Pending'
      CHECK(status IN ('Pending', 'Success', 'Rejected')),
    remark TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    handled_at TEXT,
    handled_by_admin INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id),
    FOREIGN KEY(handled_by_admin) REFERENCES admins(id)
  )
`);
db.exec("CREATE INDEX IF NOT EXISTS idx_withdrawals_user_id_id ON withdrawals(user_id, id)");
db.exec("CREATE INDEX IF NOT EXISTS idx_withdrawals_status_id ON withdrawals(status, id)");


// Workbench order records
db.exec("CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, product_id INTEGER NOT NULL, product_name TEXT NOT NULL, product_price REAL NOT NULL, commission_rate REAL NOT NULL DEFAULT 0.005, commission_amount REAL NOT NULL, rating INTEGER NOT NULL, comment TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'completed', idempotency_key TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, completed_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(user_id, idempotency_key))");

// Admin-assigned products for specific workbench order numbers
db.exec(`
  CREATE TABLE IF NOT EXISTS successive_order_assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    order_number INTEGER NOT NULL CHECK(order_number BETWEEN 1 AND 40),
    product_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'assigned' CHECK(status IN ('assigned', 'completed', 'cancelled')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, order_number),
    FOREIGN KEY(user_id) REFERENCES users(id)
  )
`);

db.exec("CREATE INDEX IF NOT EXISTS idx_successive_assignments_user_status ON successive_order_assignments(user_id, status)");
// Customer support chat messages
db.exec(`
  CREATE TABLE IF NOT EXISTS support_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    sender_type TEXT NOT NULL CHECK(sender_type IN (\x27user\x27, \x27admin\x27)),
    message TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`);
db.exec(`CREATE INDEX IF NOT EXISTS idx_support_messages_user_id_id ON support_messages(user_id, id)`);

// Customer Service conversations hidden from all admin accounts.
db.exec(`
  CREATE TABLE IF NOT EXISTS customer_service_hidden_users (
    user_id INTEGER PRIMARY KEY,
    hidden_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    hidden_by_admin INTEGER
  )
`);


// Guest customer support conversations and messages
db.exec(`
  CREATE TABLE IF NOT EXISTS guest_support_conversations (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS guest_support_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL,
    sender_type TEXT NOT NULL CHECK(sender_type IN ('guest', 'admin')),
    message TEXT NOT NULL,
    image_data BLOB,
    image_mime TEXT,
    image_name TEXT,
    guest_read_at TEXT,
    admin_read_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(conversation_id) REFERENCES guest_support_conversations(id)
  )
`);

db.exec("CREATE INDEX IF NOT EXISTS idx_guest_support_messages_conversation_id_id ON guest_support_messages(conversation_id, id)");

// Conversations hidden only from the Owner's guest-support list.
db.exec(`
  CREATE TABLE IF NOT EXISTS guest_support_owner_hidden_conversations (
    conversation_id TEXT PRIMARY KEY,
    hidden_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    hidden_by_admin INTEGER,
    FOREIGN KEY(conversation_id) REFERENCES guest_support_conversations(id),
    FOREIGN KEY(hidden_by_admin) REFERENCES admins(id)
  )
`);


const supportColumns = db.prepare("PRAGMA table_info(support_messages)").all();
if (!supportColumns.some(column => column.name === "image_data")) db.exec("ALTER TABLE support_messages ADD COLUMN image_data BLOB");
if (!supportColumns.some(column => column.name === "image_mime")) db.exec("ALTER TABLE support_messages ADD COLUMN image_mime TEXT");
if (!supportColumns.some(column => column.name === "image_name")) db.exec("ALTER TABLE support_messages ADD COLUMN image_name TEXT");
if (!supportColumns.some(column => column.name === "user_read_at")) db.exec("ALTER TABLE support_messages ADD COLUMN user_read_at TEXT");
if (!supportColumns.some(column => column.name === "admin_read_at")) db.exec("ALTER TABLE support_messages ADD COLUMN admin_read_at TEXT");

// Treat existing messages as already read during migration.
db.exec("UPDATE support_messages SET user_read_at = created_at WHERE sender_type = 'admin' AND user_read_at IS NULL");
db.exec("UPDATE support_messages SET admin_read_at = created_at WHERE sender_type = 'user' AND admin_read_at IS NULL");

// Workbench order counter
const counterColumns = db.prepare("PRAGMA table_info(users)").all();
if (!counterColumns.some(column => column.name === "workbench_order_count")) {
  db.exec("ALTER TABLE users ADD COLUMN workbench_order_count INTEGER NOT NULL DEFAULT 0");
}

// User activity tracking migration
const activityColumns = db.prepare("PRAGMA table_info(users)").all();

if (!activityColumns.some(column => column.name === "register_ip")) {
  db.exec("ALTER TABLE users ADD COLUMN register_ip TEXT");
}

if (!activityColumns.some(column => column.name === "last_login_at")) {
  db.exec("ALTER TABLE users ADD COLUMN last_login_at TEXT");
}

if (!activityColumns.some(column => column.name === "last_seen_at")) {
  db.exec("ALTER TABLE users ADD COLUMN last_seen_at TEXT");
}

const profileImageColumns = db.prepare("PRAGMA table_info(users)").all();

if (!profileImageColumns.some(column => column.name === "profile_image")) {
  db.exec("ALTER TABLE users ADD COLUMN profile_image TEXT");
}

// Create first admin from environment variables
if (process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
  const existing = db.prepare(
    "SELECT id FROM admins WHERE username = ?"
  ).get(process.env.ADMIN_USERNAME);

  if (!existing) {
    const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);

    db.prepare(`
      INSERT INTO admins (username, password_hash)
      VALUES (?, ?)
    `).run(process.env.ADMIN_USERNAME, hash);

    console.log("Initial admin account created");
  }
}

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Session storage in the SQLite database (instead of the default
// in-memory MemoryStore, which loses all logins on every restart and
// warns in production). Admin and user sessions share one table with
// a per-store sid prefix so their ids can never collide.
db.exec(`
  CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    sess TEXT NOT NULL,
    expired INTEGER NOT NULL
  )
`);
db.exec("CREATE INDEX IF NOT EXISTS idx_sessions_expired ON sessions(expired)");

class SqliteSessionStore extends session.Store {
  constructor(database, prefix) {
    super();
    this.db = database;
    this.prefix = prefix;
    this.getStmt = database.prepare("SELECT sess FROM sessions WHERE sid = ? AND expired > ?");
    this.setStmt = database.prepare(
      "INSERT INTO sessions (sid, sess, expired) VALUES (?, ?, ?) " +
      "ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expired = excluded.expired"
    );
    this.destroyStmt = database.prepare("DELETE FROM sessions WHERE sid = ?");
    this.touchStmt = database.prepare("UPDATE sessions SET expired = ? WHERE sid = ?");
  }
  _key(sid) { return this.prefix + sid; }
  _expiry(sess) {
    const expires = sess && sess.cookie && sess.cookie.expires
      ? new Date(sess.cookie.expires).getTime()
      : Date.now() + 1000 * 60 * 60 * 8;
    return Number.isFinite(expires) ? expires : Date.now() + 1000 * 60 * 60 * 8;
  }
  get(sid, cb) {
    try {
      const row = this.getStmt.get(this._key(sid), Date.now());
      cb(null, row ? JSON.parse(row.sess) : null);
    } catch (err) { cb(err); }
  }
  set(sid, sess, cb) {
    try {
      this.setStmt.run(this._key(sid), JSON.stringify(sess), this._expiry(sess));
      if (cb) cb(null);
    } catch (err) { if (cb) cb(err); }
  }
  destroy(sid, cb) {
    try {
      this.destroyStmt.run(this._key(sid));
      if (cb) cb(null);
    } catch (err) { if (cb) cb(err); }
  }
  touch(sid, sess, cb) {
    try {
      this.touchStmt.run(this._expiry(sess), this._key(sid));
      if (cb) cb(null);
    } catch (err) { if (cb) cb(err); }
  }
}

// Drop expired sessions once an hour; unref so it never keeps the process alive.
setInterval(() => {
  try { db.prepare("DELETE FROM sessions WHERE expired <= ?").run(Date.now()); } catch { /* ignore */ }
}, 1000 * 60 * 60).unref();

const isProduction = process.env.NODE_ENV === "production";

if (
  isProduction &&
  (!process.env.ADMIN_SESSION_SECRET || !process.env.USER_SESSION_SECRET)
) {
  throw new Error("ADMIN_SESSION_SECRET and USER_SESSION_SECRET must be set in production");
}

const adminSession = session({
  name: "admin.sid",
  store: new SqliteSessionStore(db, "admin:"),
  secret: isProduction
    ? process.env.ADMIN_SESSION_SECRET
    : (process.env.ADMIN_SESSION_SECRET || process.env.SESSION_SECRET || "change-this-local-secret"),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 8
  }
});

const userSession = session({
  name: "user.sid",
  store: new SqliteSessionStore(db, "user:"),
  secret: isProduction
    ? process.env.USER_SESSION_SECRET
    : (process.env.USER_SESSION_SECRET || process.env.SESSION_SECRET || "change-this-local-secret"),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 8
  }
});

const guestSessionSecret = crypto
  .createHash("sha256")
  .update((process.env.USER_SESSION_SECRET || process.env.SESSION_SECRET || "change-this-local-secret") + ":guest-support-v1")
  .digest("hex");

const guestSession = session({
  name: "guest.sid",
  store: new SqliteSessionStore(db, "guest:"),
  secret: guestSessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 8
  }
});

app.use((req, res, next) => {
  const adminPaths = [
    "/admin-login.html",
    "/admin-logout.html",
    "/api/admin/login",
    "/api/admin/logout",
    "/api/users",
    "/api/admins",
    "/api/me",
    "/api/products"
  ];

  const isAdminRequest =
    req.path.startsWith("/admin/") ||
    req.path.startsWith("/api/admin/") ||
    adminPaths.includes(req.path) ||
    req.path.startsWith("/api/users/") ||
    req.path.startsWith("/api/admins/") ||
    req.path.startsWith("/api/products/");

  const isGuestRequest =
    req.path === "/guest-customerservice.html" ||
    req.path.startsWith("/api/guest-support");

  (isAdminRequest ? adminSession : isGuestRequest ? guestSession : userSession)(req, res, next);
});

// Secret admin entry point: /kaungxadmin shows the admin login page
// (and sends an already-logged-in admin straight to the dashboard).
// The global session selector above uses the user session for this
// path, so run the admin session here to read the admin cookie.
app.get("/kaungxadmin", adminSession, (req, res) => {
  if (req.session && req.session.admin) {
    return res.redirect("/admin/user-management.html");
  }
  return res.sendFile(path.join(__dirname, "..", "admin-login.html"));
});

// API status

app.post("/api/admin/login", async (req, res) => {
  try {
    const { username, password } = req.body || {};

    if (
      typeof username !== "string" ||
      typeof password !== "string" ||
      !username.trim() ||
      !password
    ) {
      return res.status(400).json({
        status: "error",
        message: "Please enter username and password"
      });
    }

    const admin = db.prepare(
      "SELECT * FROM admins WHERE username = ?"
    ).get(username.trim());

    if (!admin) {
      return res.status(401).json({
        status: "error",
        message: "Invalid admin username or password"
      });
    }

    const matched = await bcrypt.compare(
      password,
      admin.password_hash
    );

    if (!matched) {
      return res.status(401).json({
        status: "error",
        message: "Invalid admin username or password"
      });
    }

    delete req.session.user;

    req.session.admin = {
      id: admin.id,
      username: admin.username,
      role: admin.role || "admin"
    };

    req.session.save((err) => {
      if (err) {
        return res.status(500).json({
          status: "error",
          message: "Could not create admin session"
        });
      }

      res.json({
        status: "success",
        role: admin.role || "admin",
        message: "Admin login successful"
      });
    });
  } catch (error) {
    console.error("Admin login error:", error);
    res.status(500).json({
      status: "error",
      message: "Server error"
    });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { username, password } = req.body || {};

    if (
      typeof username !== "string" ||
      typeof password !== "string" ||
      !username.trim() ||
      !password
    ) {
      return res.status(400).json({
        status: "error",
        message: "Please enter username and password"
      });
    }

    const cleanUsername = username.trim();

    const user = db.prepare(
      "SELECT * FROM users WHERE username = ?"
    ).get(cleanUsername);

    if (!user) {
      return res.status(401).json({
        status: "error",
        message: "Invalid username or password"
      });
    }

    const userMatched = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!userMatched) {
      return res.status(401).json({
        status: "error",
        message: "Invalid username or password"
      });
    }

    // Record successful user login time
    const loginTime = new Date().toISOString();

    db.prepare(
      "UPDATE users SET last_login_at = ? WHERE id = ?"
    ).run(loginTime, user.id);

    req.session.user = {
      id: user.id,
      username: user.username
    };


    req.session.save((err) => {
      if (err) {
        return res.status(500).json({
          status: "error",
          message: "Could not create login session"
        });
      }

      res.json({
        status: "success",
        role: "user",
        message: "User login successful"
      });
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      status: "error",
      message: "Server error"
    });
  }
});


// Require admin login
function requireAdmin(req, res, next) {
  if (!req.session.admin) {
    if (req.originalUrl.startsWith("/api/")) {
      return res.status(401).json({ status: "error", message: "Admin login required" });
    }
    return res.redirect("/");
  }
  next();
}

// Only the Owner can create or delete admin accounts
function requireOwner(req, res, next) {
  if (!req.session.admin || !req.session.admin.id) {
    return res.status(401).json({ status: "error", message: "Admin login required" });
  }
  const admin = db.prepare("SELECT role FROM admins WHERE id = ?")
    .get(req.session.admin.id);
  if (!admin || admin.role !== "owner") {
    return res.status(403).json({ status: "error", message: "Owner permission required" });
  }
  next();
}
// Determine which users the logged-in Admin can access.
function getAdminUserScope(req) {
  const admin = db.prepare(
    "SELECT id, role, user_scope_enabled FROM admins WHERE id = ?"
  ).get(req.session.admin.id);

  if (!admin) {
    return { unrestricted: false, adminId: -1 };
  }

  if (admin.role === "owner" || !Number(admin.user_scope_enabled)) {
    return { unrestricted: true, adminId: null };
  }

  return { unrestricted: false, adminId: Number(admin.id) };
}

function canAccessUser(req, userId) {
  const scope = getAdminUserScope(req);
  if (scope.unrestricted) return true;

  return !!db.prepare(
    "SELECT 1 FROM users WHERE id = ? AND registered_by_admin_id = ?"
  ).get(userId, scope.adminId);
}

function requireScopedUser(req, res, next) {
  const userId = Number(req.params.id || req.params.userId);

  if (!Number.isSafeInteger(userId) || userId < 1) {
    return res.status(400).json({
      status: "error",
      message: "Invalid user ID"
    });
  }

  if (!canAccessUser(req, userId)) {
    return res.status(404).json({
      status: "error",
      message: "User not found"
    });
  }

  next();
}

// Require a logged-in user session for account password changes
function requireUser(req, res, next) {
  if (!req.session.user || !req.session.user.id) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }
  next();
}

// Change the currently logged-in user's login password
app.post("/api/account/change-password", requireUser, async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body || {};
    if (typeof oldPassword !== "string" || !oldPassword ||
        typeof newPassword !== "string" || newPassword.length < 8 || newPassword.length > 128) {
      return res.status(400).json({ status: "error", message: "Enter your old password and a new password of 8 to 128 characters" });
    }
    const user = db.prepare("SELECT id, password_hash FROM users WHERE id = ?").get(req.session.user.id);
    if (!user) return res.status(401).json({ status: "error", message: "User account not found" });
    if (!(await bcrypt.compare(oldPassword, user.password_hash))) {
      return res.status(400).json({ status: "error", message: "Old password is incorrect" });
    }
    const hash = await bcrypt.hash(newPassword, 12);
    const result = db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(hash, user.id);
    if (result.changes !== 1) return res.status(500).json({ status: "error", message: "Could not update password" });
    return res.json({ status: "success", message: "Login password updated successfully" });
  } catch (error) {
    console.error("User login password change error:", error);
    return res.status(500).json({ status: "error", message: "Could not update password" });
  }
});

// Change the currently logged-in user's transaction password
app.post("/api/account/change-transaction-password", requireUser, async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body || {};
    if (typeof oldPassword !== "string" || !oldPassword ||
        typeof newPassword !== "string" || newPassword.length < 8 || newPassword.length > 128) {
      return res.status(400).json({ status: "error", message: "Enter your old transaction password and a new password of 8 to 128 characters" });
    }
    const user = db.prepare("SELECT id, transaction_password_hash FROM users WHERE id = ?").get(req.session.user.id);
    if (!user) return res.status(401).json({ status: "error", message: "User account not found" });
    if (!(await bcrypt.compare(oldPassword, user.transaction_password_hash))) {
      return res.status(400).json({ status: "error", message: "Old transaction password is incorrect" });
    }
    const hash = await bcrypt.hash(newPassword, 12);
    const result = db.prepare("UPDATE users SET transaction_password_hash = ? WHERE id = ?").run(hash, user.id);
    if (result.changes !== 1) return res.status(500).json({ status: "error", message: "Could not update transaction password" });
    return res.json({ status: "success", message: "Transaction password updated successfully" });
  } catch (error) {
    console.error("User transaction password change error:", error);
    return res.status(500).json({ status: "error", message: "Could not update transaction password" });
  }
});

function generateInviteCode() {
    const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let code = "";

    for (let i = 0; i < 6; i++) {
        code += letters[Math.floor(Math.random() * letters.length)];
    }

    return code;
}

function generateAdminInviteCode() {
    let code;

    do {
        code = "ADM" + generateInviteCode();
    } while (
        db.prepare("SELECT id FROM admins WHERE invitation_code = ?").get(code) ||
        db.prepare("SELECT id FROM users WHERE my_invite_code = ?").get(code)
    );

    return code;
}

// Generate invitation codes for existing users
const usersWithoutInviteCode = db.prepare(`
    SELECT id FROM users
    WHERE my_invite_code IS NULL OR my_invite_code = ''
`).all();

for (const user of usersWithoutInviteCode) {
    let code;

    do {
        code = generateInviteCode();
    } while (
        db.prepare(
            "SELECT id FROM users WHERE my_invite_code = ?"
        ).get(code)
    );

    db.prepare(`
        UPDATE users
        SET my_invite_code = ?
        WHERE id = ?
    `).run(code, user.id);
}

// Register a new website user
app.post("/api/verify-transaction-password", async (req, res) => {
  try {
    if (!req.session.user || !req.session.user.id) {
      return res.status(401).json({
        status: "error",
        message: "User login required"
      });
    }

    const { password } = req.body || {};

    if (typeof password !== "string" || !password) {
      return res.status(400).json({
        status: "error",
        message: "Please enter transaction password"
      });
    }

    const user = db.prepare(
      "SELECT transaction_password_hash FROM users WHERE id = ?"
    ).get(req.session.user.id);

    if (!user || !user.transaction_password_hash) {
      return res.status(401).json({
        status: "error",
        message: "User account not found"
      });
    }

    const matched = await bcrypt.compare(
      password,
      user.transaction_password_hash
    );

    if (!matched) {
      return res.status(401).json({
        status: "error",
        message: "Incorrect transaction password"
      });
    }

    return res.json({
      status: "success",
      message: "Transaction password verified"
    });
  } catch (error) {
    console.error("Transaction password verification error:", error);
    return res.status(500).json({
      status: "error",
      message: "Server error"
    });
  }
});


// Save the logged-in user's withdrawal wallet address
app.post("/api/account/wallet-address", (req, res) => {
  if (!req.session.user || !req.session.user.id) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }
  const address = typeof req.body?.wallet_address === "string"
    ? req.body.wallet_address.trim() : "";
  if (address.length < 1 || address.length > 256) {
    return res.status(400).json({ status: "error", message: "Please enter a valid wallet address" });
  }
  try {
    db.prepare("UPDATE users SET wallet_address = ? WHERE id = ?")
      .run(address, req.session.user.id);
    return res.json({ status: "success", message: "Wallet address saved successfully" });
  } catch (error) {
    console.error("Save wallet address error:", error);
    return res.status(500).json({ status: "error", message: "Could not save wallet address" });
  }
});

// Get the logged-in user's withdrawal history
app.get("/api/withdrawals", (req, res) => {
  if (!req.session.user || !req.session.user.id) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }
  try {
    const withdrawals = db.prepare(`
      SELECT id, wallet_address, amount, status, remark, created_at, handled_at
      FROM withdrawals WHERE user_id = ? ORDER BY id DESC
    `).all(req.session.user.id);
    return res.json({ status: "success", withdrawals });
  } catch (error) {
    console.error("Get withdrawals error:", error);
    return res.status(500).json({ status: "error", message: "Could not load withdrawal history" });
  }
});

// Submit a withdrawal; balance deduction and request creation are atomic
app.post("/api/withdrawals", async (req, res) => {
  if (!req.session.user || !req.session.user.id) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }

  const amountInput = req.body?.amount;
  const amountNumber = Number(amountInput);
  const password = req.body?.transaction_password;

  if (amountInput === undefined || amountInput === null ||
      String(amountInput).trim() === "" || !Number.isFinite(amountNumber) ||
      !Number.isSafeInteger(Math.round(amountNumber * 100)) || amountNumber <= 0) {
    return res.status(400).json({ status: "error", message: "Please enter a valid withdrawal amount" });
  }
  const amount = Math.round((amountNumber + Number.EPSILON) * 100) / 100;
  if (amount < 50) {
    return res.status(400).json({ status: "error", message: "Minimum withdrawal amount is $50" });
  }
  if (typeof password !== "string" || !password) {
    return res.status(400).json({ status: "error", message: "Please enter transaction password" });
  }

  try {
    const userForPassword = db.prepare(
      "SELECT transaction_password_hash FROM users WHERE id = ?"
    ).get(req.session.user.id);
    if (!userForPassword || !userForPassword.transaction_password_hash) {
      return res.status(401).json({ status: "error", message: "User account not found" });
    }
    const passwordMatches = await bcrypt.compare(password, userForPassword.transaction_password_hash);
    if (!passwordMatches) {
      return res.status(401).json({ status: "error", message: "Incorrect transaction password" });
    }

    let inTransaction = false;
    try {
      db.exec("BEGIN IMMEDIATE");
      inTransaction = true;

      const user = db.prepare(
        "SELECT id, balance, wallet_address FROM users WHERE id = ?"
      ).get(req.session.user.id);

      if (!user) {
        db.exec("ROLLBACK");
        inTransaction = false;
        return res.status(404).json({ status: "error", message: "User account not found" });
      }
      if (!user.wallet_address || !user.wallet_address.trim()) {
        db.exec("ROLLBACK");
        inTransaction = false;
        return res.status(400).json({ status: "error", message: "Please save your wallet address first" });
      }
      if (Number(user.balance) < amount) {
        db.exec("ROLLBACK");
        inTransaction = false;
        return res.status(400).json({ status: "error", message: "Insufficient balance" });
      }

      const deduction = db.prepare(
        "UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?"
      ).run(amount, user.id, amount);

      if (Number(deduction.changes) !== 1) {
        throw new Error("Balance deduction could not be completed");
      }

      const result = db.prepare(`
        INSERT INTO withdrawals (user_id, wallet_address, amount, status)
        VALUES (?, ?, ?, 'Pending')
      `).run(user.id, user.wallet_address, amount);

      db.exec("COMMIT");
      inTransaction = false;

      const updated = db.prepare("SELECT balance FROM users WHERE id = ?").get(user.id);
      return res.status(201).json({
        status: "success",
        message: "Withdrawal request submitted successfully",
        withdrawal_id: Number(result.lastInsertRowid),
        balance: Number(updated.balance)
      });
    } catch (error) {
      if (inTransaction) db.exec("ROLLBACK");
      throw error;
    }
  } catch (error) {
    console.error("Submit withdrawal error:", error);
    return res.status(500).json({ status: "error", message: "Could not submit withdrawal request" });
  }
});

// Admin: list withdrawal requests
app.get("/api/admin/withdrawals", requireAdmin, (req, res) => {
  try {
    const rows = db.prepare(`
      SELECT w.id, w.user_id, u.username, u.phone, w.amount,
             w.wallet_address, w.status, w.remark, w.created_at,
             w.handled_at
      FROM withdrawals w
      JOIN users u ON u.id = w.user_id
      ORDER BY w.id DESC
    `).all();
    return res.json({ status: "success", withdrawals: rows });
  } catch (error) {
    console.error("Admin list withdrawals error:", error);
    return res.status(500).json({ status: "error", message: "Could not load withdrawals" });
  }
});

// Admin: approve a pending request; no refund is made
app.post("/api/admin/withdrawals/:id/approve", requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) {
    return res.status(400).json({ status: "error", message: "Invalid withdrawal ID" });
  }
  let inTransaction = false;
  try {
    db.exec("BEGIN IMMEDIATE");
    inTransaction = true;
    const result = db.prepare(`
      UPDATE withdrawals
      SET status = 'Success', handled_at = CURRENT_TIMESTAMP,
          handled_by_admin = ?
      WHERE id = ? AND status = 'Pending'
    `).run(req.session.admin?.id || null, id);
    if (Number(result.changes) !== 1) {
      db.exec("ROLLBACK");
      inTransaction = false;
      return res.status(409).json({ status: "error", message: "Request not found or already handled" });
    }
    db.exec("COMMIT");
    inTransaction = false;
    return res.json({ status: "success", message: "Withdrawal approved" });
  } catch (error) {
    if (inTransaction) db.exec("ROLLBACK");
    console.error("Approve withdrawal error:", error);
    return res.status(500).json({ status: "error", message: "Could not approve withdrawal" });
  }
});

// Admin: reject a pending request and refund exactly once
app.post("/api/admin/withdrawals/:id/reject", requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) {
    return res.status(400).json({ status: "error", message: "Invalid withdrawal ID" });
  }
  const remark = typeof req.body?.remark === "string" ? req.body.remark.trim().slice(0, 500) : "";
  let inTransaction = false;
  try {
    db.exec("BEGIN IMMEDIATE");
    inTransaction = true;

    const withdrawal = db.prepare(
      "SELECT user_id, amount FROM withdrawals WHERE id = ? AND status = 'Pending'"
    ).get(id);
    if (!withdrawal) {
      db.exec("ROLLBACK");
      inTransaction = false;
      return res.status(409).json({ status: "error", message: "Request not found or already handled" });
    }

    const changed = db.prepare(`
      UPDATE withdrawals
      SET status = 'Rejected', remark = ?, handled_at = CURRENT_TIMESTAMP,
          handled_by_admin = ?
      WHERE id = ? AND status = 'Pending'
    `).run(remark, req.session.admin?.id || null, id);

    if (Number(changed.changes) !== 1) {
      throw new Error("Withdrawal status could not be updated");
    }

    const refunded = db.prepare(
      "UPDATE users SET balance = balance + ? WHERE id = ?"
    ).run(withdrawal.amount, withdrawal.user_id);

    if (Number(refunded.changes) !== 1) {
      throw new Error("User balance refund could not be completed");
    }

    db.exec("COMMIT");
    inTransaction = false;
    return res.json({ status: "success", message: "Withdrawal rejected and balance refunded" });
  } catch (error) {
    if (inTransaction) db.exec("ROLLBACK");
    console.error("Reject withdrawal error:", error);
    return res.status(500).json({ status: "error", message: "Could not reject withdrawal" });
  }
});

app.post("/api/register", async (req, res) => {
  try {
    const {
      username, phone, password,
      transactionPassword, gender, inviteCode
    } = req.body || {};
const normalizedInviteCode =
      typeof inviteCode === "string"
        ? inviteCode.trim().toUpperCase()
        : "";

    const adminInviter = db.prepare(
      "SELECT id FROM admins WHERE invitation_code = ? AND user_scope_enabled = 1"
    ).get(normalizedInviteCode);

    const validInviteCode =
      !!adminInviter ||
      normalizedInviteCode === "DSVSH" ||
      !!db.prepare(
        "SELECT id FROM users WHERE my_invite_code = ?"
      ).get(normalizedInviteCode);

    if (!validInviteCode) {
      return res.status(400).json({
        status: "error",
        message: "Invalid invitation code"
      });
    }

    if (
      typeof username !== "string" ||
      typeof phone !== "string" ||
      typeof password !== "string" ||
      typeof transactionPassword !== "string" ||
      !/^[a-zA-Z0-9_-]{3,30}$/.test(username.trim()) ||
      !/^[0-9+()\-\s]{7,20}$/.test(phone.trim()) ||
      password.length < 8 ||
      transactionPassword.length < 8
    ) {
      return res.status(400).json({
        status: "error",
        message: "Please check your registration details. Passwords must be at least 8 characters."
      });
    }

    if (gender && !["male", "female"].includes(gender)) {
      return res.status(400).json({
        status: "error",
        message: "Invalid gender"
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const transactionHash = await bcrypt.hash(transactionPassword, 12);
let myInviteCode;

do {
    myInviteCode = generateInviteCode();
} while (
    db.prepare("SELECT id FROM users WHERE my_invite_code = ?")
      .get(myInviteCode)
);
    const result = db.prepare(`
      INSERT INTO users
(username, phone, password_hash, transaction_password_hash, gender, profile_image, invite_code, balance, my_invite_code, register_ip, registered_by_admin_id)
VALUES (?, ?, ?, ?, ?, ?, ?, 5, ?, ?, ?)
    `).run(
    username.trim(),
    phone.trim(),
    passwordHash,
    transactionHash,
    gender || null,
    gender === "male" ? "/media/profile_avatar_icons/male-1.png" :
    gender === "female" ? "/media/profile_avatar_icons/female-1.png" : null,
    normalizedInviteCode,
    myInviteCode,
    req.ip || null,
    adminInviter ? Number(adminInviter.id) : null
);

    res.status(201).json({
      status: "success",
      message: "Account created successfully",
      userId: Number(result.lastInsertRowid)
    });

  } catch (error) {
    if (error.code === "ERR_SQLITE_ERROR" &&
        error.message.includes("UNIQUE")) {
      return res.status(409).json({
        status: "error",
        message: "Username or phone number already exists"
      });
    }

    console.error(error);
    res.status(500).json({
      status: "error",
      message: "Registration failed"
    });
  }
});

// View registered users (admin only)
app.get("/api/users", requireAdmin, (req, res) => {
  const scope = getAdminUserScope(req);

  const query = `
    SELECT id, username, phone, gender, invite_code,
           balance, special_lucky_bonus, credit_score, my_invite_code, created_at, register_ip, last_login_at, last_seen_at
    FROM users
    ${scope.unrestricted ? "" : "WHERE registered_by_admin_id = ?"}
    ORDER BY id DESC
  `;

  const users = scope.unrestricted
    ? db.prepare(query).all()
    : db.prepare(query).all(scope.adminId);

  res.json({
    status: "success",
    users
  });
});

// Reset one user's Workbench order counter (admin only)
app.post("/api/users/:id/reset-orders", requireAdmin, requireScopedUser, (req, res) => {
  try {
    const userId = Number(req.params.id);
    if (!Number.isInteger(userId) || userId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user ID" });
    }
    const result = db.prepare(
      "UPDATE users SET workbench_order_count = 0 WHERE id = ?"
    ).run(userId);
    if (result.changes === 0) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }
    return res.json({ status: "success", userId, orderCount: 0, orderLimit: 40 });
  } catch (error) {
    console.error("Reset order counter error:", error);
    return res.status(500).json({ status: "error", message: "Could not reset order counter" });
  }
});

// Admin: update a user's login and/or transaction password
app.post("/api/users/:id/passwords", requireAdmin, requireScopedUser, async (req, res) => {
  try {
    const userId = Number(req.params.id);
    if (!Number.isInteger(userId) || userId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user ID" });
    }

    const user = db.prepare("SELECT id FROM users WHERE id = ?").get(userId);
    if (!user) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }

    const body = req.body || {};
    const updates = [];
    const values = [];

    if (body.loginPassword !== undefined && body.loginPassword !== "") {
      if (typeof body.loginPassword !== "string" ||
          body.loginPassword.length < 8 || body.loginPassword.length > 128) {
        return res.status(400).json({
          status: "error",
          message: "Login password must be 8 to 128 characters"
        });
      }
      updates.push("password_hash = ?");
      values.push(await bcrypt.hash(body.loginPassword, 12));
    }

    if (body.transactionPassword !== undefined && body.transactionPassword !== "") {
      if (typeof body.transactionPassword !== "string" ||
          body.transactionPassword.length < 8 || body.transactionPassword.length > 128) {
        return res.status(400).json({
          status: "error",
          message: "Transaction password must be 8 to 128 characters"
        });
      }
      updates.push("transaction_password_hash = ?");
      values.push(await bcrypt.hash(body.transactionPassword, 12));
    }

    if (updates.length === 0) {
      return res.status(400).json({
        status: "error",
        message: "Enter at least one new password"
      });
    }

    values.push(userId);
    db.prepare("UPDATE users SET " + updates.join(", ") + " WHERE id = ?").run(...values);

    return res.json({
      status: "success",
      userId,
      loginPasswordUpdated: updates.includes("password_hash = ?"),
      transactionPasswordUpdated: updates.includes("transaction_password_hash = ?")
    });
  } catch (error) {
    console.error("Admin password update error:", error);
    return res.status(500).json({
      status: "error",
      message: "Could not update user password"
    });
  }
});

// Admin: update a user's username
app.post("/api/users/:id/username", requireAdmin, requireScopedUser, (req, res) => {
  try {
    const userId = Number(req.params.id);
    if (!Number.isInteger(userId) || userId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user ID" });
    }

    const username = typeof req.body?.username === "string"
      ? req.body.username.trim()
      : "";

    if (!/^[a-zA-Z0-9_-]{3,30}$/.test(username)) {
      return res.status(400).json({
        status: "error",
        message: "Username must be 3 to 30 characters and use only letters, numbers, underscores or hyphens"
      });
    }

    const user = db.prepare("SELECT id FROM users WHERE id = ?").get(userId);
    if (!user) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }

    db.prepare("UPDATE users SET username = ? WHERE id = ?").run(username, userId);
    return res.json({ status: "success", userId, username });
  } catch (error) {
    if (String(error.message || "").includes("UNIQUE constraint failed")) {
      return res.status(409).json({
        status: "error",
        message: "This username is already in use"
      });
    }
    console.error("Admin username update error:", error);
    return res.status(500).json({
      status: "error",
      message: "Could not update username"
    });
  }
});

// Manage user balance (admin only)
app.post("/api/users/:id/balance", requireAdmin, requireScopedUser, (req, res) => {
  try {
    const userId = Number(req.params.id);
    const { action, amount } = req.body || {};
    const value = Number(amount);

    if (!Number.isInteger(userId) || userId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user ID" });
    }

    if (!["add", "deduct", "set"].includes(action) ||
        !Number.isFinite(value) || value < 0 || value > 1000000000 ||
        (action !== "set" && value === 0)) {
      return res.status(400).json({ status: "error", message: "Invalid action or amount" });
    }

    const user = db.prepare(
      "SELECT id, balance FROM users WHERE id = ?"
    ).get(userId);

    if (!user) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }

    const currentBalance = Number(user.balance);
    let newBalance = value;

    if (action === "add") newBalance = currentBalance + value;
    if (action === "deduct") newBalance = currentBalance - value;

    if (!Number.isFinite(newBalance) || newBalance < 0 || newBalance > 1000000000) {
      return res.status(400).json({ status: "error", message: "Insufficient balance or invalid result" });
    }

    db.prepare("UPDATE users SET balance = ? WHERE id = ?")
      .run(newBalance, userId);

    if (action === "add") {
      db.prepare(
        "INSERT INTO balance_transactions (user_id, amount) VALUES (?, ?)"
      ).run(userId, value);
    }

    res.json({
      status: "success",
      userId,
      balance: newBalance
    });
  } catch (error) {
    console.error("Balance update error:", error);
    res.status(500).json({ status: "error", message: "Could not update balance" });
  }
});

// Manage Special Lucky Bonus separately from wallet balance (admin only)
app.post("/api/users/:id/special-lucky-bonus", requireAdmin, requireScopedUser, (req, res) => {
  try {
    const userId = Number(req.params.id);
    const { action, amount } = req.body || {};
    const value = Number(amount);

    if (!Number.isInteger(userId) || userId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user ID" });
    }

    if (!["add", "deduct", "set"].includes(action) ||
        !Number.isFinite(value) || value < 0 || value > 1000000000 ||
        (action !== "set" && value === 0)) {
      return res.status(400).json({ status: "error", message: "Invalid action or amount" });
    }

    const user = db.prepare(
      "SELECT id, special_lucky_bonus FROM users WHERE id = ?"
    ).get(userId);

    if (!user) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }

    const currentBonus = Number(user.special_lucky_bonus || 0);
    let newBonus = value;
    if (action === "add") newBonus = currentBonus + value;
    if (action === "deduct") newBonus = currentBonus - value;

    if (!Number.isFinite(newBonus) || newBonus < 0 || newBonus > 1000000000) {
      return res.status(400).json({ status: "error", message: "Invalid bonus amount" });
    }

    db.prepare("UPDATE users SET special_lucky_bonus = ? WHERE id = ?")
      .run(newBonus, userId);

    res.json({ status: "success", userId, special_lucky_bonus: newBonus });
  } catch (error) {
    console.error("Special Lucky Bonus update error:", error);
    res.status(500).json({ status: "error", message: "Could not update Special Lucky Bonus" });
  }
});

// Update one user's Credit Score percentage (admin only)
app.post("/api/users/:id/credit-score", requireAdmin, requireScopedUser, (req, res) => {
  try {
    const userId = Number(req.params.id);
    const creditScore = Number(req.body?.credit_score);

    if (!Number.isInteger(userId) || userId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user ID" });
    }

    if (!Number.isFinite(creditScore) || creditScore < 0 || creditScore > 100) {
      return res.status(400).json({ status: "error", message: "Credit Score must be between 0 and 100" });
    }

    const result = db.prepare(
      "UPDATE users SET credit_score = ? WHERE id = ?"
    ).run(creditScore, userId);

    if (!result.changes) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }

    res.json({ status: "success", userId, credit_score: creditScore });
  } catch (error) {
    console.error("Credit Score update error:", error);
    res.status(500).json({ status: "error", message: "Could not update Credit Score" });
  }
});

// Successive Order assignment management (admin only)

app.get("/api/admin/successive-orders/:userId", requireAdmin, requireScopedUser, (req, res) => {
  try {
    const userId = Number(req.params.userId);
    if (!Number.isInteger(userId) || userId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user ID" });
    }

    const user = db.prepare(
      "SELECT id, username, balance, workbench_order_count FROM users WHERE id = ?"
    ).get(userId);

    if (!user) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }

    const assignments = db.prepare(`
      SELECT
        a.id, a.order_number, a.product_id, a.status,
        a.created_at, a.updated_at,
        p.name AS product_name, p.price AS product_price,
        p.cover AS product_cover
      FROM successive_order_assignments a
      LEFT JOIN products p ON p.id = a.product_id
      WHERE a.user_id = ?
      ORDER BY a.order_number ASC
    `).all(userId);

    return res.json({
      status: "success",
      user,
      orderLimit: 40,
      assignments
    });
  } catch (error) {
    console.error("Load successive assignments error:", error);
    return res.status(500).json({ status: "error", message: "Could not load assignments" });
  }
});

app.post("/api/admin/successive-orders/:userId", requireAdmin, requireScopedUser, (req, res) => {
  let inTransaction = false;
  try {
    const userId = Number(req.params.userId);
    const orderNumber = Number(req.body.orderNumber);
    const productId = Number(req.body.productId);

    if (!Number.isInteger(userId) || userId < 1 ||
        !Number.isInteger(orderNumber) || orderNumber < 1 || orderNumber > 40 ||
        !Number.isInteger(productId) || productId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user, order number, or product" });
    }

    db.exec("BEGIN IMMEDIATE");
    inTransaction = true;

    const user = db.prepare(
      "SELECT id, workbench_order_count FROM users WHERE id = ?"
    ).get(userId);

    if (!user) {
      db.exec("ROLLBACK");
      inTransaction = false;
      return res.status(404).json({ status: "error", message: "User not found" });
    }

    if (orderNumber <= Number(user.workbench_order_count || 0)) {
      db.exec("ROLLBACK");
      inTransaction = false;
      return res.status(409).json({ status: "error", message: "This order number has already been passed" });
    }

    const product = db.prepare(
      "SELECT id FROM products WHERE id = ?"
    ).get(productId);

    if (!product) {
      db.exec("ROLLBACK");
      inTransaction = false;
      return res.status(404).json({ status: "error", message: "Product not found" });
    }

    const existing = db.prepare(
      "SELECT id, status FROM successive_order_assignments WHERE user_id = ? AND order_number = ?"
    ).get(userId, orderNumber);

    if (existing && existing.status !== "cancelled") {
      db.exec("ROLLBACK");
      inTransaction = false;
      return res.status(409).json({ status: "error", message: "A product is already assigned to this order number" });
    }

    if (existing) {
      db.prepare(`
        UPDATE successive_order_assignments
        SET product_id = ?, status = 'assigned', updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
      `).run(productId, existing.id);
    } else {
      db.prepare(`
        INSERT INTO successive_order_assignments (user_id, order_number, product_id)
        VALUES (?, ?, ?)
      `).run(userId, orderNumber, productId);
    }

    db.exec("COMMIT");
    inTransaction = false;

    return res.status(201).json({
      status: "success",
      message: "Product assigned successfully",
      userId,
      orderNumber,
      productId
    });
  } catch (error) {
    if (inTransaction) db.exec("ROLLBACK");
    console.error("Create successive assignment error:", error);
    return res.status(500).json({ status: "error", message: "Could not assign product" });
  }
});

app.delete("/api/admin/successive-orders/:assignmentId", requireAdmin, (req, res) => {
  try {
    const assignmentId = Number(req.params.assignmentId);
    if (!Number.isInteger(assignmentId) || assignmentId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid assignment ID" });
    }

    const assignment = db.prepare(`
      SELECT a.id, a.status, a.order_number, u.workbench_order_count, u.id AS user_id
      FROM successive_order_assignments a
      JOIN users u ON u.id = a.user_id
      WHERE a.id = ?
    `).get(assignmentId);

    if (!assignment) {
      return res.status(404).json({ status: "error", message: "Assignment not found" });
    }

    if (!canAccessUser(req, Number(assignment.user_id))) {
      return res.status(404).json({ status: "error", message: "Assignment not found" });
    }

    if (assignment.status !== "assigned" ||
        assignment.order_number <= Number(assignment.workbench_order_count || 0)) {
      return res.status(409).json({ status: "error", message: "This assignment can no longer be removed" });
    }

    db.prepare(`
      UPDATE successive_order_assignments
      SET status = 'cancelled', updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(assignmentId);

    return res.json({ status: "success", message: "Assignment cancelled" });
  } catch (error) {
    console.error("Delete successive assignment error:", error);
    return res.status(500).json({ status: "error", message: "Could not cancel assignment" });
  }
});

// Create new admin account
app.post("/api/admins", requireOwner, async (req, res) => {
  try {
    const { username, password } = req.body || {};

    if (
      typeof username !== "string" ||
      typeof password !== "string" ||
      !/^[a-zA-Z0-9_-]{3,30}$/.test(username) ||
      password.length < 8
    ) {
      return res.status(400).json({
        status: "error",
        message: "Username must be 3-30 characters and password at least 8 characters"
      });
    }

    const existing = db.prepare(
      "SELECT id FROM admins WHERE username = ?"
    ).get(username);

    if (existing) {
      return res.status(409).json({
        status: "error",
        message: "Username already exists"
      });
    }

    const hash = await bcrypt.hash(password, 12);
    const invitationCode = generateAdminInviteCode();

    const result = db.prepare(`
      INSERT INTO admins (username, password_hash, invitation_code, user_scope_enabled)
      VALUES (?, ?, ?, 1)
    `).run(username, hash, invitationCode);

    res.status(201).json({
      status: "success",
      message: "Admin account created",
      admin: {
        id: Number(result.lastInsertRowid),
        username,
        invitationCode
      }
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      status: "error",
      message: "Could not create admin account"
    });
  }
});

// List admin accounts (password hashes are never returned)
app.get("/api/admins", requireAdmin, (req, res) => {
  try {
    const currentAdminRole = db.prepare(
      "SELECT role FROM admins WHERE id = ?"
    ).get(req.session.admin.id)?.role || "admin";

    const admins = currentAdminRole === "owner"
      ? db.prepare("SELECT id, username, role, invitation_code FROM admins ORDER BY id").all()
      : db.prepare("SELECT id, username, role FROM admins ORDER BY id").all();

    return res.json({
      status: "success",
      admins,
      currentAdminId: Number(req.session.admin.id),
      currentAdminRole
    });
  } catch (error) {
    console.error("List admins error:", error);
    return res.status(500).json({
      status: "error",
      message: "Could not load admin accounts"
    });
  }
});

// Delete an admin account safely
app.delete("/api/admins/:id", requireOwner, (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isSafeInteger(id) || id < 1) {
      return res.status(400).json({
        status: "error",
        message: "Invalid admin ID"
      });
    }

    if (id === Number(req.session.admin.id)) {
      return res.status(403).json({
        status: "error",
        message: "You cannot delete your own admin account"
      });
    }

    const targetAdmin = db.prepare(
      "SELECT role FROM admins WHERE id = ?"
    ).get(id);
    if (targetAdmin && targetAdmin.role === "owner") {
      return res.status(403).json({
        status: "error",
        message: "The Owner account cannot be deleted"
      });
    }

    const total = db.prepare(
      "SELECT COUNT(*) AS total FROM admins"
    ).get().total;

    if (total <= 1) {
      return res.status(409).json({
        status: "error",
        message: "The last admin account cannot be deleted"
      });
    }

    const result = db.prepare(
      "DELETE FROM admins WHERE id = ?"
    ).run(id);

    if (result.changes === 0) {
      return res.status(404).json({
        status: "error",
        message: "Admin account not found"
      });
    }

    return res.json({
      status: "success",
      message: "Admin account deleted"
    });
  } catch (error) {
    console.error("Delete admin error:", error);
    return res.status(500).json({
      status: "error",
      message: "Could not delete admin account"
    });
  }
});

// Get currently logged-in account

app.get("/api/account", (req, res) => {
  if (req.session.user) {
    const user = db.prepare(`
      SELECT id, username, phone, balance, special_lucky_bonus, credit_score, my_invite_code, profile_image, wallet_address
FROM users
WHERE id = ?
    `).get(req.session.user.id);

    if (!user) {
      return res.status(401).json({
        status: "error",
        message: "User account not found"
      });
    }

    const easternDateFormatter = new Intl.DateTimeFormat("en-US", {
      timeZone: "America/New_York",
      year: "numeric",
      month: "2-digit",
      day: "2-digit"
    });

    const getEasternDateKey = (date) => {
      const parts = Object.fromEntries(
        easternDateFormatter.formatToParts(date).map(part => [part.type, part.value])
      );
      return `${parts.year}-${parts.month}-${parts.day}`;
    };

    const todayEasternDate = getEasternDateKey(new Date());

    const todayOrderRows = db.prepare(`
      SELECT commission_amount, completed_at
      FROM orders
      WHERE user_id = ?
        AND status = 'completed'
        AND completed_at IS NOT NULL
    `).all(user.id);

    const todayEarningsCents = todayOrderRows.reduce((total, order) => {
      const completedAt = new Date(
        `${String(order.completed_at).replace(" ", "T")}Z`
      );

      if (
        !Number.isNaN(completedAt.getTime()) &&
        getEasternDateKey(completedAt) === todayEasternDate
      ) {
        return total + Math.round(Number(order.commission_amount || 0) * 100);
      }

      return total;
    }, 0);

    return res.json({
      status: "success",
      account: {
    id: user.id,
    username: user.username,
    phone: user.phone || "",
    balance: user.balance,
    today_earnings: todayEarningsCents / 100,
    special_lucky_bonus: user.special_lucky_bonus,
    credit_score: user.credit_score,
    my_invite_code: user.my_invite_code,
        profile_image: user.profile_image,
        wallet_address: user.wallet_address || ""
}
    });
  }


  return res.status(401).json({
    status: "error",
    message: "Please login first"
  });
});
// Current admin information
app.get("/api/me", requireAdmin, (req, res) => {
  res.json({
    status: "success",
    admin: req.session.admin
  });
});

// Logout current user or admin session
app.post("/api/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({
        status: "error",
        message: "Logout failed"
      });
    }
    res.clearCookie("user.sid");
    res.json({ status: "success", message: "User logged out successfully" });
  });
});

app.post("/api/admin/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({
        status: "error",
        message: "Admin logout failed"
      });
    }
    res.clearCookie("admin.sid");
    res.json({ status: "success", message: "Admin logged out successfully" });
  });
});

// Protect admin HTML pages

app.use((req, res, next) => {
  const publicPages = [
    "/",
    "/index.html",
    "/register.html",
    "/guest-customerservice.html",
    "/admin-login.html",
    "/admin-logout.html"
  ];

  if (
    req.method === "GET" &&
    req.path.endsWith(".html") &&
    !publicPages.includes(req.path)
  ) {
    // Admin pages require Admin login
    if (req.path.startsWith("/admin/")) {
      if (!req.session.admin) {
        return res.redirect("/admin-login.html");
      }

    } else {
      // Normal website pages require User login only
      if (!req.session.user) {
        return res.redirect("/");
      }
    }
  }

  next();
});


// Serve website files

// Admin Product Management API
app.get("/api/products", requireAdmin, (req, res) => {
  const products = db.prepare("SELECT * FROM products ORDER BY id DESC").all();
  res.json({ status: "success", products });
});


const productUploadDir = path.join(UPLOAD_ROOT, "products");
fs.mkdirSync(productUploadDir, { recursive: true });

const productImageUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, productUploadDir),
    filename: (req, file, cb) => {
      const ext = ({
        "image/jpeg": ".jpg",
        "image/png": ".png",
        "image/gif": ".gif",
        "image/webp": ".webp",
        "image/avif": ".avif"
      })[file.mimetype];
      cb(null, "product-" + Date.now() + "-" + require("node:crypto").randomBytes(8).toString("hex") + ext);
    }
  }),
  limits: { fileSize: 5 * 1024 * 1024, files: 5 },
  fileFilter: (req, file, cb) => {
    const allowed = ["image/jpeg", "image/png", "image/gif", "image/webp", "image/avif"];
    if (!allowed.includes(file.mimetype)) {
      return cb(new Error("Only JPG, PNG, GIF, WEBP or AVIF images are allowed"));
    }
    cb(null, true);
  }
});


const avatarUploadDir = path.join(UPLOAD_ROOT, "avatars");
fs.mkdirSync(avatarUploadDir, { recursive: true });

const avatarUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, avatarUploadDir),
    filename: (req, file, cb) => {
      const ext = ({
        "image/jpeg": ".jpg",
        "image/png": ".png",
        "image/webp": ".webp",
        "image/avif": ".avif"
      })[file.mimetype];

      cb(null, "avatar-" + Date.now() + "-" +
        require("node:crypto").randomBytes(8).toString("hex") + ext);
    }
  }),
  limits: { fileSize: 3 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => {
    const allowed = ["image/jpeg", "image/png", "image/webp", "image/avif"];
    if (!allowed.includes(file.mimetype)) {
      return cb(new Error("Only JPG, PNG, WEBP or AVIF images are allowed"));
    }
    cb(null, true);
  }
});

// Save a preset profile avatar
app.post("/api/account/profile-avatar", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }

  const allowedAvatars = [
    "/media/profile_avatar_icons/male-1.png",
    "/media/profile_avatar_icons/male-2.png",
    "/media/profile_avatar_icons/male-3.png",
    "/media/profile_avatar_icons/male-4.png",
    "/media/profile_avatar_icons/male-5.png",
    "/media/profile_avatar_icons/female-1.png",
    "/media/profile_avatar_icons/female-2.png",
    "/media/profile_avatar_icons/female-3.png",
    "/media/profile_avatar_icons/female-4.png"
  ];
  const avatar = String(req.body?.avatar || "");

  if (!allowedAvatars.includes(avatar)) {
    return res.status(400).json({ status: "error", message: "Invalid avatar selection" });
  }

  db.prepare("UPDATE users SET profile_image = ? WHERE id = ?")
    .run(avatar, req.session.user.id);

  res.json({ status: "success", profile_image: avatar });
});

// Upload a profile image from the device gallery
app.post("/api/account/profile-image", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }

  avatarUpload.single("profile")(req, res, (error) => {
    if (error) {
      return res.status(400).json({
        status: "error",
        message: error.message || "Profile image upload failed"
      });
    }

    if (!req.file) {
      return res.status(400).json({ status: "error", message: "Please select an image" });
    }

    const imageUrl = "/uploads/avatars/" + req.file.filename;

    db.prepare("UPDATE users SET profile_image = ? WHERE id = ?")
      .run(imageUrl, req.session.user.id);

    res.json({ status: "success", profile_image: imageUrl });
  });
});

function productImageFields(req) {
  const fields = ["cover", "goods_album_1", "goods_album_2", "goods_album_3", "goods_album_4"];
  const columns = ["cover", "album1", "album2", "album3", "album4"];
  const result = {};
  fields.forEach((field, index) => {
    const uploaded = req.files && req.files[field] && req.files[field][0];
    result[columns[index]] = uploaded
      ? "/uploads/products/" + uploaded.filename
      : (req.body[columns[index]] ?? req.body[field] ?? "");
  });
  return result;
}

app.post("/api/products", requireAdmin, productImageUpload.fields([
  { name: "cover", maxCount: 1 },
  { name: "goods_album_1", maxCount: 1 },
  { name: "goods_album_2", maxCount: 1 },
  { name: "goods_album_3", maxCount: 1 },
  { name: "goods_album_4", maxCount: 1 }
]), (req, res) => {
  const { name, price, score, description } = req.body || {};
  const { cover, album1, album2, album3, album4 } = productImageFields(req);
  const productPrice = Number(price);
  const productScore = Number(score ?? 0);

  if (typeof name !== "string" || !name.trim() ||
      !Number.isFinite(productPrice) || productPrice < 0 ||
      !Number.isFinite(productScore) || productScore < 0 || productScore > 5) {
    return res.status(400).json({ status: "error", message: "Invalid product data" });
  }

  const result = db.prepare(`
    INSERT INTO products (name, cover, price, score, description, album1, album2, album3, album4)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(name.trim(), cover || "", productPrice, productScore, description || "",
    album1 || "", album2 || "", album3 || "", album4 || "");

  const product = db.prepare("SELECT * FROM products WHERE id = ?").get(Number(result.lastInsertRowid));
  res.status(201).json({ status: "success", product });
});

app.put("/api/products/:id", requireAdmin, productImageUpload.fields([
  { name: "cover", maxCount: 1 },
  { name: "goods_album_1", maxCount: 1 },
  { name: "goods_album_2", maxCount: 1 },
  { name: "goods_album_3", maxCount: 1 },
  { name: "goods_album_4", maxCount: 1 }
]), (req, res) => {
  const id = Number(req.params.id);
  const { name, price, score, description } = req.body || {};
  const existing = db.prepare("SELECT * FROM products WHERE id = ?").get(id);
  if (!existing) return res.status(404).json({ status: "error", message: "Product not found" });
  const images = productImageFields(req);
  const cover = req.files?.cover?.[0] ? images.cover : (req.body.cover ?? existing.cover);
  const album1 = req.files?.goods_album_1?.[0] ? images.album1 : (req.body.album1 ?? req.body.goods_album_1 ?? existing.album1);
  const album2 = req.files?.goods_album_2?.[0] ? images.album2 : (req.body.album2 ?? req.body.goods_album_2 ?? existing.album2);
  const album3 = req.files?.goods_album_3?.[0] ? images.album3 : (req.body.album3 ?? req.body.goods_album_3 ?? existing.album3);
  const album4 = req.files?.goods_album_4?.[0] ? images.album4 : (req.body.album4 ?? req.body.goods_album_4 ?? existing.album4);
  const productPrice = Number(price);
  const productScore = Number(score ?? 0);

  if (!Number.isInteger(id) || typeof name !== "string" || !name.trim() ||
      !Number.isFinite(productPrice) || productPrice < 0 ||
      !Number.isFinite(productScore) || productScore < 0 || productScore > 5) {
    return res.status(400).json({ status: "error", message: "Invalid product data" });
  }

  const result = db.prepare(`
    UPDATE products
    SET name = ?, cover = ?, price = ?, score = ?, description = ?,
        album1 = ?, album2 = ?, album3 = ?, album4 = ?
    WHERE id = ?
  `).run(name.trim(), cover || "", productPrice, productScore, description || "",
    album1 || "", album2 || "", album3 || "", album4 || "", id);

  if (result.changes === 0) {
    return res.status(404).json({ status: "error", message: "Product not found" });
  }

  res.json({ status: "success", product: db.prepare("SELECT * FROM products WHERE id = ?").get(id) });
});

app.delete("/api/products/:id", requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    return res.status(400).json({ status: "error", message: "Invalid product ID" });
  }

  const result = db.prepare("DELETE FROM products WHERE id = ?").run(id);
  if (result.changes === 0) {
    return res.status(404).json({ status: "error", message: "Product not found" });
  }

  res.json({ status: "success", message: "Product deleted", id });
});


app.post("/api/workbench/heartbeat", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({
      status: "error",
      message: "Please login first"
    });
  }

  const lastSeen = new Date().toISOString();

  const result = db.prepare(
    "UPDATE users SET last_seen_at = ? WHERE id = ?"
  ).run(lastSeen, req.session.user.id);

  if (result.changes === 0) {
    return res.status(401).json({
      status: "error",
      message: "User account not found"
    });
  }

  res.json({
    status: "success",
    last_seen_at: lastSeen
  });
});


// US Eastern calendar-day boundaries converted to UTC (DST-aware).
const easternDayDateFormatter = new Intl.DateTimeFormat("en-US", {
  timeZone: "America/New_York",
  year: "numeric", month: "2-digit", day: "2-digit"
});
const easternDayTimeFormatter = new Intl.DateTimeFormat("en-US", {
  timeZone: "America/New_York",
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit",
  hourCycle: "h23"
});

function getEasternDayUtcBounds(date = new Date()) {
  const parts = Object.fromEntries(
    easternDayDateFormatter.formatToParts(date).map(p => [p.type, p.value])
  );
  const y = Number(parts.year), m = Number(parts.month), d = Number(parts.day);

  function midnightUtc(year, month, day) {
    const target = Date.UTC(year, month - 1, day);
    let guess = target;
    for (let i = 0; i < 4; i++) {
      const p = Object.fromEntries(
        easternDayTimeFormatter.formatToParts(new Date(guess))
          .map(part => [part.type, part.value])
      );
      const actual = Date.UTC(
        Number(p.year), Number(p.month) - 1, Number(p.day),
        Number(p.hour), Number(p.minute), Number(p.second)
      );
      guess += target - actual;
    }
    return new Date(guess);
  }

  const next = new Date(Date.UTC(y, m - 1, d + 1));
  const sql = value => value.toISOString().slice(0, 19).replace("T", " ");
  return {
    start: sql(midnightUtc(y, m, d)),
    end: sql(midnightUtc(next.getUTCFullYear(), next.getUTCMonth() + 1, next.getUTCDate()))
  };
}

app.get("/api/workbench/products", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({
      status: "error",
      message: "Please login first"
    });
  }

  try {
    const user = db.prepare(
      "SELECT balance, workbench_order_count FROM users WHERE id = ?"
    ).get(req.session.user.id);

    if (!user) {
      return res.status(401).json({
        status: "error",
        message: "User account not found"
      });
    }

    const userId = req.session.user.id;
    const balance = Number(user.balance);
    const orderCount = Number(user.workbench_order_count || 0);
    const nextOrderNumber = orderCount + 1;

    if (nextOrderNumber <= 40) {
      const assignment = db.prepare(`
        SELECT
          a.id AS assignment_id,
          a.order_number,
          p.*
        FROM successive_order_assignments a
        JOIN products p ON p.id = a.product_id
        WHERE a.user_id = ?
          AND a.order_number = ?
          AND a.status = 'assigned'
      `).get(userId, nextOrderNumber);

      if (assignment) {
        const shortfall = Math.max(
          0,
          Math.round((Number(assignment.price) - balance) * 100) / 100
        );

        return res.json({
          status: "success",
          balance,
          orderCount,
          orderLimit: 40,
          products: [assignment],
          assignment: {
            id: assignment.assignment_id,
            orderNumber: assignment.order_number,
            assigned: true,
            pending: shortfall > 0,
            shortfall
          }
        });
      }
    }

    // No assignment: preserve the original automatic product selection.
    const { start: easternDayStart, end: easternDayEnd } = getEasternDayUtcBounds();
    const products = db.prepare(
      `SELECT * FROM products p
       WHERE p.price <= ?
       AND NOT EXISTS (
         SELECT 1 FROM orders o
         WHERE o.user_id = ?
           AND o.product_id = p.id
           AND o.status = 'completed'
           AND o.completed_at >= ?
           AND o.completed_at < ?
       )
       ORDER BY p.price DESC, p.id DESC`
    ).all(balance, userId, easternDayStart, easternDayEnd);

    return res.json({
      status: "success",
      balance,
      orderCount,
      orderLimit: 40,
      products,
      assignment: null
    });
  } catch (error) {
    console.error("Workbench products error:", error);
    return res.status(500).json({
      status: "error",
      message: "Could not load workbench products"
    });
  }
});

// Return only the logged-in user's real workbench order history.
app.get("/api/workbench/transactions", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }
  try {
    const transactions = db.prepare(
      "SELECT id, amount, status, created_at FROM balance_transactions WHERE user_id = ? ORDER BY id DESC"
    ).all(req.session.user.id);
    return res.json({ status: "success", transactions });
  } catch (error) {
    console.error("Workbench transactions error:", error);
    return res.status(500).json({ status: "error", message: "Could not load transaction history" });
  }
});

app.get("/api/workbench/records", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({
      status: "error",
      message: "Please login first"
    });
  }

  const filter = String(req.query.status || "all").toLowerCase();

  if (!["all", "pending", "completed"].includes(filter)) {
    return res.status(400).json({
      status: "error",
      message: "Invalid records status"
    });
  }

  try {
    const records = db.prepare(`
      SELECT
        o.id,
        o.product_id,
        o.product_name,
        o.product_price,
        o.commission_rate,
        o.commission_amount,
        o.rating,
        o.comment,
        o.status,
        o.created_at,
        o.completed_at,
        COALESCE(p.cover, '') AS product_cover
      FROM orders o
      LEFT JOIN products p ON p.id = o.product_id
      WHERE o.user_id = ?
        AND (? = 'all' OR o.status = ?)
      ORDER BY COALESCE(o.completed_at, o.created_at) DESC, o.id DESC
    `).all(req.session.user.id, filter, filter);

    return res.json({
      status: "success",
      records
    });
  } catch (error) {
    console.error("Workbench records error:", error);
    return res.status(500).json({
      status: "error",
      message: "Could not load order records"
    });
  }
});

// Create and complete a workbench order; credit commission exactly once
app.post("/api/workbench/orders", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }

  const rating = Number(req.body.rating);
  const comment = String(req.body.comment || "").trim();
  const idempotencyKey = String(req.body.idempotencyKey || "").trim();

  if (!Number.isInteger(rating) || rating < 1 || rating > 5 || !comment || comment.length > 2000) {
    return res.status(400).json({ status: "error", message: "Valid rating and review are required" });
  }

  if (!/^[A-Za-z0-9-]{16,100}$/.test(idempotencyKey)) {
    return res.status(400).json({ status: "error", message: "Invalid order request key" });
  }

  let inTransaction = false;

  try {
    db.exec("BEGIN IMMEDIATE");
    inTransaction = true;

    const userId = req.session.user.id;

    const existing = db.prepare(
      "SELECT * FROM orders WHERE user_id = ? AND idempotency_key = ?"
    ).get(userId, idempotencyKey);

    if (existing && existing.status !== 'pending') {
      const currentUser = db.prepare(
        "SELECT balance, workbench_order_count FROM users WHERE id = ?"
      ).get(userId);

      db.exec("COMMIT");
      inTransaction = false;

      return res.json({
        status: "success",
        replayed: true,
        order: existing,
        balance: currentUser.balance,
        orderCount: Number(currentUser.workbench_order_count),
        orderLimit: 40
      });
    }

    const user = db.prepare(
      "SELECT id, balance, workbench_order_count FROM users WHERE id = ?"
    ).get(userId);

    if (!user) {
      db.exec("ROLLBACK");
      inTransaction = false;
      return res.status(401).json({
        status: "error",
        message: "User account not found"
      });
    }

    const orderCount = Number(user.workbench_order_count || 0);

    if (orderCount >= 40) {
      db.exec("ROLLBACK");
      inTransaction = false;
      return res.status(403).json({
        status: "error",
        message: "Order limit reached (40/40). Please contact admin to reset your order counter.",
        orderCount: 40,
        orderLimit: 40
      });
    }

    const nextOrderNumber = orderCount + 1;

    const assignment = db.prepare(`
      SELECT
        a.id AS assignment_id,
        a.order_number,
        p.id AS product_id,
        p.name AS product_name,
        p.price AS product_price
      FROM successive_order_assignments a
      LEFT JOIN products p ON p.id = a.product_id
      WHERE a.user_id = ?
        AND a.order_number = ?
        AND a.status = 'assigned'
    `).get(userId, nextOrderNumber);

    let product;

    if (assignment) {
      if (!assignment.product_id) {
        db.exec("ROLLBACK");
        inTransaction = false;
        return res.status(409).json({
          status: "error",
          message: "The assigned product is no longer available. Please contact Customer Service.",
          orderNumber: nextOrderNumber
        });
      }

      const balanceCents = Math.round(Number(user.balance) * 100);
      const priceCents = Math.round(Number(assignment.product_price) * 100);
      const shortfallCents = Math.max(0, priceCents - balanceCents);

      if (shortfallCents > 0) {
        const pendingRate = 0.05;
        const pendingCommission =
          Math.round(priceCents * pendingRate) / 100;

        const pendingRecord = db.prepare(`
          SELECT id FROM orders
          WHERE user_id = ?
            AND product_id = ?
            AND status = 'pending'
          ORDER BY id DESC
          LIMIT 1
        `).get(userId, assignment.product_id);

        if (!pendingRecord) {
          db.prepare(`
            INSERT INTO orders (
              user_id, product_id, product_name, product_price,
              commission_rate, commission_amount, rating, comment,
              status, idempotency_key, completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, NULL)
          `).run(
            userId,
            assignment.product_id,
            assignment.product_name,
            priceCents / 100,
            pendingRate,
            pendingCommission,
            rating,
            comment,
            idempotencyKey
          );
        }

        db.exec("COMMIT");
        inTransaction = false;

        return res.status(409).json({
          status: "pending",
          pending: true,
          message: "Insufficient balance for this assigned order. Please contact Customer Service.",
          orderNumber: nextOrderNumber,
          productPrice: priceCents / 100,
          balance: balanceCents / 100,
          shortfall: shortfallCents / 100,
          orderCount,
          orderLimit: 40
        });
      }

      product = db.prepare(
        "SELECT * FROM products WHERE id = ?"
      ).get(assignment.product_id);

    } else {
      const { start: easternDayStart, end: easternDayEnd } = getEasternDayUtcBounds();
      product = db.prepare(`
        SELECT * FROM products p
        WHERE p.price <= ?
          AND NOT EXISTS (
            SELECT 1 FROM orders o
            WHERE o.user_id = ?
              AND o.product_id = p.id
              AND o.status = 'completed'
              AND o.completed_at >= ?
              AND o.completed_at < ?
          )
        ORDER BY p.price DESC, p.id DESC
        LIMIT 1
      `).get(user.balance, userId, easternDayStart, easternDayEnd);

      if (!product) {
        db.exec("ROLLBACK");
        inTransaction = false;
        return res.status(400).json({
          status: "error",
          message: "No product available within your balance"
        });
      }
    }

    const commissionRate = assignment ? 0.05 : 0.005;
    const pendingOrder = assignment
      ? db.prepare(`
          SELECT * FROM orders
          WHERE user_id = ?
            AND product_id = ?
            AND status = 'pending'
          ORDER BY id DESC
          LIMIT 1
        `).get(userId, product.id)
      : null;
    const commissionCents = Math.round(Number(product.price) * commissionRate * 100);
    const commission = commissionCents / 100;

    const newBalance =
      (Math.round(Number(user.balance) * 100) + commissionCents) / 100;

    db.prepare(`
      UPDATE users
      SET balance = ?,
          workbench_order_count = workbench_order_count + 1
      WHERE id = ?
    `).run(newBalance, userId);

    let orderId;

    if (pendingOrder) {
      db.prepare(`
        UPDATE orders
        SET commission_rate = ?,
            commission_amount = ?,
            rating = ?,
            comment = ?,
            status = 'completed',
            completed_at = CURRENT_TIMESTAMP,
            idempotency_key = ?
        WHERE id = ?
          AND status = 'pending'
      `).run(
        commissionRate,
        commission,
        rating,
        comment,
        idempotencyKey,
        pendingOrder.id
      );

      orderId = Number(pendingOrder.id);
    } else {
      const inserted = db.prepare(`
        INSERT INTO orders (
          user_id, product_id, product_name, product_price,
          commission_rate, commission_amount, rating, comment,
          status, idempotency_key
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        userId,
        product.id,
        product.name,
        product.price,
        commissionRate,
        commission,
        rating,
        comment,
        "completed",
        idempotencyKey
      );

      orderId = Number(inserted.lastInsertRowid);
    }

    if (assignment) {
      db.prepare(`
        UPDATE successive_order_assignments
        SET status = 'completed',
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
          AND status = 'assigned'
      `).run(assignment.assignment_id);
    }

    const order = db.prepare(
      "SELECT * FROM orders WHERE id = ?"
    ).get(orderId);

    db.exec("COMMIT");
    inTransaction = false;

    return res.status(201).json({
      status: "success",
      replayed: false,
      order,
      balance: newBalance,
      orderCount: nextOrderNumber,
      orderLimit: 40
    });

  } catch (error) {
    if (inTransaction) db.exec("ROLLBACK");

    console.error("Workbench order error:", error);

    return res.status(500).json({
      status: "error",
      message: "Could not complete order"
    });
  }
});
const supportUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ["image/jpeg", "image/png", "image/gif", "image/webp", "image/avif"];
    if (!allowed.includes(file.mimetype)) {
      return cb(new Error("Only JPG, PNG, GIF, WEBP or AVIF images are allowed"));
    }
    cb(null, true);
  }
});

function formatSupportMessage(row) {
  const date = new Date(String(row.created_at).replace(" ", "T") + "Z");
  return {
    id: row.id,
    sender_is_staff: row.sender_type === "admin",
    message: row.message,
    image_url: row.image_data ? `/api/workbench/support/messages/${row.id}/image` : null,
    created_at: date.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }),
    created_date: date.toISOString().slice(0, 10),
    created_date_display: date.toLocaleDateString("en-US", {
      year: "numeric", month: "long", day: "2-digit"
    })
  };
}


// Customer support unread counts and read receipts

app.get("/api/workbench/support/unread", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }
  const row = db.prepare(`
    SELECT COUNT(*) AS count
    FROM support_messages
    WHERE user_id = ? AND sender_type = 'admin' AND user_read_at IS NULL
  `).get(req.session.user.id);
  res.json({ status: "success", count: row.count });
});

app.post("/api/workbench/support/read", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }
  const result = db.prepare(`
    UPDATE support_messages
    SET user_read_at = CURRENT_TIMESTAMP
    WHERE user_id = ? AND sender_type = 'admin' AND user_read_at IS NULL
  `).run(req.session.user.id);
  res.json({ status: "success", marked_read: result.changes });
});

app.get("/api/admin/support/unread", requireAdmin, (req, res) => {
  try {
    const scope = getAdminUserScope(req);
    const conversations = scope.unrestricted
      ? db.prepare(`
          SELECT user_id, COUNT(*) AS unread_count
          FROM support_messages
          WHERE sender_type = 'user' AND admin_read_at IS NULL
          GROUP BY user_id
        `).all()
      : db.prepare(`
          SELECT sm.user_id, COUNT(*) AS unread_count
          FROM support_messages sm
          INNER JOIN users u ON u.id = sm.user_id
          WHERE sm.sender_type = 'user'
            AND sm.admin_read_at IS NULL
            AND u.registered_by_admin_id = ?
          GROUP BY sm.user_id
        `).all(scope.adminId);

    const total = conversations.reduce((sum, row) => sum + row.unread_count, 0);
    res.json({ status: "success", count: total, conversations });
  } catch (error) {
    console.error("Admin support unread count error:", error);
    res.status(500).json({ status: "error", message: "Could not load unread count" });
  }
});

app.post("/api/admin/support/conversations/:userId/read", requireAdmin, (req, res) => {
  const userId = Number(req.params.userId);
  if (!Number.isSafeInteger(userId) || userId < 1) {
    return res.status(400).json({ status: "error", message: "Invalid user ID" });
  }
  if (!canAccessUser(req, userId)) {
    return res.status(404).json({ status: "error", message: "User not found" });
  }
  const result = db.prepare(`
    UPDATE support_messages
    SET admin_read_at = CURRENT_TIMESTAMP
    WHERE user_id = ? AND sender_type = 'user' AND admin_read_at IS NULL
  `).run(userId);
  res.json({ status: "success", marked_read: result.changes });
});

app.get("/api/workbench/support/messages", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }
  const after = Math.max(0, Number.parseInt(req.query.after, 10) || 0);
  const rows = db.prepare(`
    SELECT id, user_id, sender_type, message, image_data, created_at
    FROM support_messages
    WHERE user_id = ? AND id > ?
    ORDER BY id ASC
  `).all(req.session.user.id, after);

  res.json({ status: "success", messages: rows.map(formatSupportMessage) });
});

app.post(
  "/api/workbench/support/messages",
  (req, res, next) => {
    if (!req.session.user) {
      return res.status(401).json({ status: "error", message: "Please login first" });
    }
    next();
  },
  supportUpload.single("image"),
  (req, res) => {
    const message = String(req.body.message || "").trim();
    const file = req.file;

    if ((!message && !file) || message.length > 2000) {
      return res.status(400).json({
        status: "error",
        message: "Enter a message or attach an image. Text limit is 2000 characters."
      });
    }

    try {
      const result = db.prepare(`
        INSERT INTO support_messages
          (user_id, sender_type, message, image_data, image_mime, image_name)
        VALUES (?, 'user', ?, ?, ?, ?)
      `).run(
        req.session.user.id,
        message,
        file ? file.buffer : null,
        file ? file.mimetype : null,
        file ? file.originalname.slice(0, 255) : null
      );

      const row = db.prepare(`
        SELECT id, user_id, sender_type, message, image_data, created_at
        FROM support_messages WHERE id = ?
      `).get(Number(result.lastInsertRowid));

      res.status(201).json({
        status: "success",
        message: formatSupportMessage(row)
      });
    } catch (error) {
      console.error("User support message error:", error);
      res.status(500).json({ status: "error", message: "Could not save message" });
    }
  }
);

app.get("/api/workbench/support/messages/:id/image", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ status: "error", message: "Please login first" });
  }
  const row = db.prepare(`
    SELECT image_data, image_mime
    FROM support_messages
    WHERE id = ? AND user_id = ? AND sender_type IN ('user', 'admin')
  `).get(Number(req.params.id), req.session.user.id);

  if (!row || !row.image_data) {
    return res.status(404).send("Image not found");
  }
  res.set("Content-Type", row.image_mime);
  res.set("Cache-Control", "private, no-store");
  res.send(row.image_data);
});


app.get("/api/admin/support/conversations", requireAdmin, (req, res) => {
  const search = String(req.query.search || "").trim().slice(0, 100);

  try {
    const scope = getAdminUserScope(req);
    const scopeFilter = scope.unrestricted
      ? ""
      : "AND u.registered_by_admin_id = ?";

    const params = scope.unrestricted
      ? ["%" + search + "%"]
      : ["%" + search + "%", scope.adminId];

    const conversations = db.prepare(`
      SELECT
        u.id AS user_id,
        u.username,
        latest.message AS last_message,
        latest.sender_type AS last_sender,
        latest.created_at AS last_message_at,
        totals.message_count,
        COALESCE(unread.unread_count, 0) AS unread_count
      FROM users u
      INNER JOIN (
        SELECT user_id, MAX(id) AS last_id, COUNT(*) AS message_count
        FROM support_messages
        GROUP BY user_id
      ) totals ON totals.user_id = u.id
      INNER JOIN support_messages latest ON latest.id = totals.last_id
      LEFT JOIN (
        SELECT user_id, COUNT(*) AS unread_count
        FROM support_messages
        WHERE sender_type = 'user' AND admin_read_at IS NULL
        GROUP BY user_id
      ) unread ON unread.user_id = u.id
      WHERE u.username LIKE ?
        ${scopeFilter}
        AND NOT EXISTS (
          SELECT 1 FROM customer_service_hidden_users hidden
          WHERE hidden.user_id = u.id
        )
      ORDER BY latest.id DESC
    `).all(...params);

    res.json({ status: "success", conversations });
  } catch (error) {
    console.error("Admin support conversations error:", error);
    res.status(500).json({ status: "error", message: "Could not load conversations" });
  }
});


app.post("/api/admin/support/conversations/hide", requireOwner, (req, res) => {
  try {
    const ids = req.body && req.body.userIds;
    if (!Array.isArray(ids) || ids.length < 1 || ids.length > 200) {
      return res.status(400).json({ status: "error", message: "Select between 1 and 200 conversations." });
    }

    const uniqueIds = [...new Set(ids.map(Number))];
    if (uniqueIds.some(id => !Number.isSafeInteger(id) || id < 1)) {
      return res.status(400).json({ status: "error", message: "Invalid user ID." });
    }

    const insertHidden = db.prepare(`
      INSERT OR IGNORE INTO customer_service_hidden_users (user_id, hidden_by_admin)
      SELECT id, ? FROM users WHERE id = ?
    `);

    db.exec("BEGIN IMMEDIATE");

    try {
      let hiddenCount = 0;
      for (const id of uniqueIds) {
        hiddenCount += insertHidden.run(req.session.admin.id, id).changes;
      }
      db.exec("COMMIT");
      res.json({ status: "success", hidden_count: hiddenCount });
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  } catch (error) {
    console.error("Hide Customer Service conversations error:", error);
    res.status(500).json({ status: "error", message: "Could not hide conversations." });
  }
});

app.get("/api/admin/support/conversations/:userId/messages", requireAdmin, (req, res) => {
  const userId = Number(req.params.userId);
  if (!Number.isSafeInteger(userId) || userId < 1) {
    return res.status(400).json({ status: "error", message: "Invalid user ID" });
  }

  if (!canAccessUser(req, userId)) {
    return res.status(404).json({ status: "error", message: "User not found" });
  }

  const user = db.prepare("SELECT id, username FROM users WHERE id = ?").get(userId);
  if (!user) {
    return res.status(404).json({ status: "error", message: "User not found" });
  }

  try {
    const rows = db.prepare(`
      SELECT id, user_id, sender_type, message, image_data, created_at
      FROM support_messages
      WHERE user_id = ?
      ORDER BY id ASC
    `).all(userId);

    const messages = rows.map(row => {
      const item = formatSupportMessage(row);
      if (row.image_data) {
        item.image_url = `/api/admin/support/messages/${row.id}/image`;
      }
      return item;
    });

    res.json({ status: "success", user, messages });
  } catch (error) {
    console.error("Admin support history error:", error);
    res.status(500).json({ status: "error", message: "Could not load chat history" });
  }
});

app.post(
  "/api/admin/support/conversations/:userId/messages",
  requireAdmin,
  (req, res, next) => {
    const userId = Number(req.params.userId);
    if (!Number.isSafeInteger(userId) || userId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user ID" });
    }
    const user = db.prepare("SELECT id FROM users WHERE id = ?").get(userId);
    if (!user || !canAccessUser(req, userId)) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }
    req.supportTargetUserId = userId;
    next();
  },
  supportUpload.single("image"),
  (req, res) => {
    const message = String(req.body.message || "").trim();
    const file = req.file;

    if ((!message && !file) || message.length > 2000) {
      return res.status(400).json({
        status: "error",
        message: "Enter a message or attach an image. Text limit is 2000 characters."
      });
    }

    try {
      const result = db.prepare(`
        INSERT INTO support_messages
          (user_id, sender_type, message, image_data, image_mime, image_name)
        VALUES (?, 'admin', ?, ?, ?, ?)
      `).run(
        req.supportTargetUserId,
        message,
        file ? file.buffer : null,
        file ? file.mimetype : null,
        file ? file.originalname.slice(0, 255) : null
      );

      const row = db.prepare(`
        SELECT id, user_id, sender_type, message, image_data, created_at
        FROM support_messages WHERE id = ?
      `).get(Number(result.lastInsertRowid));

      const item = formatSupportMessage(row);
      if (row.image_data) {
        item.image_url = `/api/admin/support/messages/${row.id}/image`;
      }

      res.status(201).json({ status: "success", message: item });
    } catch (error) {
      console.error("Admin support reply error:", error);
      res.status(500).json({ status: "error", message: "Could not send reply" });
    }
  }
);

app.get("/api/admin/support/messages/:id/image", requireAdmin, (req, res) => {
  const messageId = Number(req.params.id);
  if (!Number.isSafeInteger(messageId) || messageId < 1) {
    return res.status(400).send("Invalid image ID");
  }

  const row = db.prepare(`
    SELECT user_id, image_data, image_mime
    FROM support_messages
    WHERE id = ?
  `).get(messageId);

  if (!row || !row.image_data || !canAccessUser(req, Number(row.user_id))) {
    return res.status(404).send("Image not found");
  }

  res.set("Content-Type", row.image_mime);
  res.set("Cache-Control", "private, no-store");
  res.send(row.image_data);
});




// Owner-only Hidden Customer Service Conversations

function isHiddenCustomerServiceUser(userId) {
  return !!db.prepare(`
    SELECT 1 FROM customer_service_hidden_users WHERE user_id = ?
  `).get(userId);
}

app.get("/api/admin/support/hidden-conversations", requireOwner, (req, res) => {
  const search = String(req.query.search || "").trim().slice(0, 100);

  try {
    const conversations = db.prepare(`
      SELECT
        u.id AS user_id,
        u.username,
        hidden.hidden_at,
        latest.message AS last_message,
        latest.sender_type AS last_sender,
        latest.created_at AS last_message_at,
        COALESCE(totals.message_count, 0) AS message_count,
        COALESCE(unread.unread_count, 0) AS unread_count
      FROM customer_service_hidden_users hidden
      INNER JOIN users u ON u.id = hidden.user_id
      LEFT JOIN (
        SELECT user_id, MAX(id) AS last_id, COUNT(*) AS message_count
        FROM support_messages
        GROUP BY user_id
      ) totals ON totals.user_id = u.id
      LEFT JOIN support_messages latest ON latest.id = totals.last_id
      LEFT JOIN (
        SELECT user_id, COUNT(*) AS unread_count
        FROM support_messages
        WHERE sender_type = 'user' AND admin_read_at IS NULL
        GROUP BY user_id
      ) unread ON unread.user_id = u.id
      WHERE u.username LIKE ?
      ORDER BY COALESCE(latest.id, 0) DESC, hidden.hidden_at DESC
    `).all("%" + search + "%");

    res.json({ status: "success", conversations });
  } catch (error) {
    console.error("Hidden Customer Service conversations error:", error);
    res.status(500).json({ status: "error", message: "Could not load hidden conversations." });
  }
});

app.get("/api/admin/support/hidden-conversations/:userId/messages", requireOwner, (req, res) => {
  const userId = Number(req.params.userId);

  if (!Number.isSafeInteger(userId) || userId < 1) {
    return res.status(400).json({ status: "error", message: "Invalid user ID." });
  }

  if (!isHiddenCustomerServiceUser(userId)) {
    return res.status(404).json({ status: "error", message: "Hidden conversation not found." });
  }

  const user = db.prepare("SELECT id, username FROM users WHERE id = ?").get(userId);
  if (!user) {
    return res.status(404).json({ status: "error", message: "User not found." });
  }

  try {
    const rows = db.prepare(`
      SELECT id, user_id, sender_type, message, image_data, created_at
      FROM support_messages
      WHERE user_id = ?
      ORDER BY id ASC
    `).all(userId);

    const messages = rows.map(row => {
      const item = formatSupportMessage(row);
      if (row.image_data) {
        item.image_url = `/api/admin/support/hidden-messages/${row.id}/image`;
      }
      return item;
    });

    res.json({ status: "success", user, messages });
  } catch (error) {
    console.error("Hidden Customer Service history error:", error);
    res.status(500).json({ status: "error", message: "Could not load hidden chat history." });
  }
});

app.post("/api/admin/support/hidden-conversations/:userId/read", requireOwner, (req, res) => {
  const userId = Number(req.params.userId);

  if (!Number.isSafeInteger(userId) || userId < 1) {
    return res.status(400).json({ status: "error", message: "Invalid user ID." });
  }

  if (!isHiddenCustomerServiceUser(userId)) {
    return res.status(404).json({ status: "error", message: "Hidden conversation not found." });
  }

  try {
    const result = db.prepare(`
      UPDATE support_messages
      SET admin_read_at = CURRENT_TIMESTAMP
      WHERE user_id = ? AND sender_type = 'user' AND admin_read_at IS NULL
    `).run(userId);

    res.json({ status: "success", marked_read: result.changes });
  } catch (error) {
    console.error("Hidden Customer Service read receipt error:", error);
    res.status(500).json({ status: "error", message: "Could not mark messages as read." });
  }
});

app.post(
  "/api/admin/support/hidden-conversations/:userId/messages",
  requireOwner,
  (req, res, next) => {
    const userId = Number(req.params.userId);

    if (!Number.isSafeInteger(userId) || userId < 1) {
      return res.status(400).json({ status: "error", message: "Invalid user ID." });
    }

    if (!isHiddenCustomerServiceUser(userId)) {
      return res.status(404).json({ status: "error", message: "Hidden conversation not found." });
    }

    const user = db.prepare("SELECT id FROM users WHERE id = ?").get(userId);
    if (!user) {
      return res.status(404).json({ status: "error", message: "User not found." });
    }

    req.supportTargetUserId = userId;
    next();
  },
  supportUpload.single("image"),
  (req, res) => {
    const message = String(req.body.message || "").trim();
    const file = req.file;

    if ((!message && !file) || message.length > 2000) {
      return res.status(400).json({
        status: "error",
        message: "Enter a message or attach an image. Text limit is 2000 characters."
      });
    }

    try {
      const result = db.prepare(`
        INSERT INTO support_messages
          (user_id, sender_type, message, image_data, image_mime, image_name)
        VALUES (?, 'admin', ?, ?, ?, ?)
      `).run(
        req.supportTargetUserId,
        message,
        file ? file.buffer : null,
        file ? file.mimetype : null,
        file ? file.originalname.slice(0, 255) : null
      );

      const row = db.prepare(`
        SELECT id, user_id, sender_type, message, image_data, created_at
        FROM support_messages WHERE id = ?
      `).get(Number(result.lastInsertRowid));

      const item = formatSupportMessage(row);
      if (row.image_data) {
        item.image_url = `/api/admin/support/hidden-messages/${row.id}/image`;
      }

      res.status(201).json({ status: "success", message: item });
    } catch (error) {
      console.error("Hidden Customer Service reply error:", error);
      res.status(500).json({ status: "error", message: "Could not send reply." });
    }
  }
);

app.get("/api/admin/support/hidden-messages/:id/image", requireOwner, (req, res) => {
  const messageId = Number(req.params.id);

  if (!Number.isSafeInteger(messageId) || messageId < 1) {
    return res.status(400).send("Invalid image ID.");
  }

  const row = db.prepare(`
    SELECT message.image_data, message.image_mime
    FROM support_messages message
    INNER JOIN customer_service_hidden_users hidden
      ON hidden.user_id = message.user_id
    WHERE message.id = ?
  `).get(messageId);

  if (!row || !row.image_data) {
    return res.status(404).send("Image not found.");
  }

  res.set("Content-Type", row.image_mime);
  res.set("Cache-Control", "private, no-store");
  res.send(row.image_data);
});

app.post("/api/admin/support/hidden-conversations/:userId/restore", requireOwner, (req, res) => {
  const userId = Number(req.params.userId);

  if (!Number.isSafeInteger(userId) || userId < 1) {
    return res.status(400).json({ status: "error", message: "Invalid user ID." });
  }

  try {
    const result = db.prepare(`
      DELETE FROM customer_service_hidden_users WHERE user_id = ?
    `).run(userId);

    if (!result.changes) {
      return res.status(404).json({ status: "error", message: "Hidden conversation not found." });
    }

    res.json({ status: "success", restored: true });
  } catch (error) {
    console.error("Restore Customer Service conversation error:", error);
    res.status(500).json({ status: "error", message: "Could not restore conversation." });
  }
});

// Guest customer support message formatting
function formatGuestSupportMessage(row, imagePrefix) {
  const date = new Date(String(row.created_at).replace(" ", "T") + "Z");
  return {
    id: row.id,
    sender_is_staff: row.sender_type === "admin",
    message: row.message,
    image_url: row.image_data ? `${imagePrefix}/${row.id}/image` : null,
    created_at: date.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }),
    created_date: date.toISOString().slice(0, 10),
    created_date_display: date.toLocaleDateString("en-US", {
      year: "numeric", month: "long", day: "2-digit"
    })
  };
}

// Create or retrieve the private guest conversation for this browser session
app.get("/api/guest-support/session", (req, res) => {
  try {
    if (!req.session.guestConversationId) {
      const conversationId = crypto.randomUUID();
      db.prepare(`
        INSERT INTO guest_support_conversations (id)
        VALUES (?)
      `).run(conversationId);
      req.session.guestConversationId = conversationId;
      return req.session.save((error) => {
        if (error) {
          console.error("Guest support session save error:", error);
          return res.status(500).json({ status: "error", message: "Could not start support chat" });
        }
        res.json({ status: "success", conversation_id: conversationId });
      });
    }

    const conversation = db.prepare(`
      SELECT id FROM guest_support_conversations WHERE id = ?
    `).get(req.session.guestConversationId);

    if (!conversation) {
      const conversationId = crypto.randomUUID();
      db.prepare("INSERT INTO guest_support_conversations (id) VALUES (?)").run(conversationId);
      req.session.guestConversationId = conversationId;
      return req.session.save((error) => {
        if (error) {
          console.error("Guest support session save error:", error);
          return res.status(500).json({ status: "error", message: "Could not start support chat" });
        }
        res.json({ status: "success", conversation_id: conversationId });
      });
    }

    res.json({ status: "success", conversation_id: conversation.id });
  } catch (error) {
    console.error("Guest support session error:", error);
    res.status(500).json({ status: "error", message: "Could not start support chat" });
  }
});

// Guest loads messages belonging only to the conversation in their server session
app.get("/api/guest-support/messages", (req, res) => {
  const conversationId = req.session.guestConversationId;
  if (!conversationId) {
    return res.status(400).json({ status: "error", message: "Start a support session first" });
  }

  const after = Math.max(0, Number.parseInt(req.query.after, 10) || 0);
  try {
    db.prepare(`
      UPDATE guest_support_messages
      SET guest_read_at = CURRENT_TIMESTAMP
      WHERE conversation_id = ? AND sender_type = 'admin' AND guest_read_at IS NULL
    `).run(conversationId);

    const rows = db.prepare(`
      SELECT id, sender_type, message, image_data, created_at
      FROM guest_support_messages
      WHERE conversation_id = ? AND id > ?
      ORDER BY id ASC
    `).all(conversationId, after);

    db.prepare(`
      UPDATE guest_support_conversations
      SET last_seen_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(conversationId);

    res.json({
      status: "success",
      messages: rows.map(row =>
        formatGuestSupportMessage(row, "/api/guest-support/messages")
      )
    });
  } catch (error) {
    console.error("Guest support history error:", error);
    res.status(500).json({ status: "error", message: "Could not load messages" });
  }
});

// Guest sends a text message or image
app.post(
  "/api/guest-support/messages",
  (req, res, next) => {
    if (!req.session.guestConversationId) {
      return res.status(400).json({ status: "error", message: "Start a support session first" });
    }
    next();
  },
  supportUpload.single("image"),
  (req, res) => {
    const conversationId = req.session.guestConversationId;
    const message = String(req.body.message || "").trim();
    const file = req.file;

    if ((!message && !file) || message.length > 2000) {
      return res.status(400).json({
        status: "error",
        message: "Enter a message or attach an image. Text limit is 2000 characters."
      });
    }

    try {
      const result = db.prepare(`
        INSERT INTO guest_support_messages
          (conversation_id, sender_type, message, image_data, image_mime, image_name)
        VALUES (?, 'guest', ?, ?, ?, ?)
      `).run(
        conversationId,
        message,
        file ? file.buffer : null,
        file ? file.mimetype : null,
        file ? file.originalname.slice(0, 255) : null
      );

      db.prepare(`
        UPDATE guest_support_conversations
        SET last_seen_at = CURRENT_TIMESTAMP
        WHERE id = ?
      `).run(conversationId);

      const row = db.prepare(`
        SELECT id, sender_type, message, image_data, created_at
        FROM guest_support_messages WHERE id = ?
      `).get(Number(result.lastInsertRowid));

      res.status(201).json({
        status: "success",
        message: formatGuestSupportMessage(row, "/api/guest-support/messages")
      });
    } catch (error) {
      console.error("Guest support message error:", error);
      res.status(500).json({ status: "error", message: "Could not save message" });
    }
  }
);

// Guest marks staff replies as read
app.post("/api/guest-support/read", (req, res) => {
  const conversationId = req.session.guestConversationId;
  if (!conversationId) {
    return res.status(400).json({ status: "error", message: "Start a support session first" });
  }

  const result = db.prepare(`
    UPDATE guest_support_messages
    SET guest_read_at = CURRENT_TIMESTAMP
    WHERE conversation_id = ? AND sender_type = 'admin' AND guest_read_at IS NULL
  `).run(conversationId);

  res.json({ status: "success", marked_read: result.changes });
});

// Guest image access is restricted to their own session conversation
app.get("/api/guest-support/messages/:id/image", (req, res) => {
  const conversationId = req.session.guestConversationId;
  if (!conversationId) {
    return res.status(401).send("Support session required");
  }

  const messageId = Number(req.params.id);
  if (!Number.isSafeInteger(messageId) || messageId < 1) {
    return res.status(400).send("Invalid image ID");
  }

  const row = db.prepare(`
    SELECT image_data, image_mime
    FROM guest_support_messages
    WHERE id = ? AND conversation_id = ?
  `).get(messageId, conversationId);

  if (!row || !row.image_data) {
    return res.status(404).send("Image not found");
  }

  res.set("Content-Type", row.image_mime);
  res.set("Cache-Control", "private, no-store");
  res.send(row.image_data);
});

// Admin lists guest conversations
app.get("/api/admin/guest-support/conversations", requireAdmin, (req, res) => {
  try {
    const conversations = db.prepare(`
      SELECT
        c.id AS conversation_id,
        latest.message AS last_message,
        latest.sender_type AS last_sender,
        latest.created_at AS last_message_at,
        totals.message_count,
        COALESCE(unread.unread_count, 0) AS unread_count
      FROM guest_support_conversations c
      INNER JOIN (
        SELECT conversation_id, MAX(id) AS last_id, COUNT(*) AS message_count
        FROM guest_support_messages
        GROUP BY conversation_id
      ) totals ON totals.conversation_id = c.id
      INNER JOIN guest_support_messages latest ON latest.id = totals.last_id
      LEFT JOIN (
        SELECT conversation_id, COUNT(*) AS unread_count
        FROM guest_support_messages
        WHERE sender_type = 'guest' AND admin_read_at IS NULL
        GROUP BY conversation_id
      ) unread ON unread.conversation_id = c.id
      WHERE (
        SELECT role FROM admins WHERE id = ?
      ) != 'owner'
      OR NOT EXISTS (
        SELECT 1 FROM guest_support_owner_hidden_conversations hidden
        WHERE hidden.conversation_id = c.id
      )
      ORDER BY latest.id DESC
    `).all(req.session.admin.id);

    res.json({ status: "success", conversations });
  } catch (error) {
    console.error("Admin guest support conversations error:", error);
    res.status(500).json({ status: "error", message: "Could not load guest conversations" });
  }
});

// Owner hides selected guest conversations from the Owner's list only.
app.post("/api/admin/guest-support/conversations/hide", requireOwner, (req, res) => {
  try {
    const ids = req.body && req.body.conversationIds;
    if (!Array.isArray(ids) || ids.length < 1 || ids.length > 200) {
      return res.status(400).json({
        status: "error",
        message: "Select between 1 and 200 conversations."
      });
    }

    const uniqueIds = [...new Set(ids.map(id => String(id || "")))];
    if (uniqueIds.some(id => !/^[0-9a-f-]{36}$/i.test(id))) {
      return res.status(400).json({ status: "error", message: "Invalid conversation ID." });
    }

    const insertHidden = db.prepare(`
      INSERT OR IGNORE INTO guest_support_owner_hidden_conversations
        (conversation_id, hidden_by_admin)
      SELECT id, ? FROM guest_support_conversations WHERE id = ?
    `);

    const hideMany = db.transaction(() => {
      let hiddenCount = 0;
      for (const id of uniqueIds) {
        hiddenCount += insertHidden.run(req.session.admin.id, id).changes;
      }
      return hiddenCount;
    });

    const hiddenCount = hideMany();
    res.json({ status: "success", hidden_count: hiddenCount });
  } catch (error) {
    console.error("Hide guest conversations error:", error);
    res.status(500).json({ status: "error", message: "Could not hide conversations." });
  }
});

// Admin loads messages in one guest conversation
app.get("/api/admin/guest-support/conversations/:conversationId/messages", requireAdmin, (req, res) => {
  const conversationId = String(req.params.conversationId || "");
  if (!/^[0-9a-f-]{36}$/i.test(conversationId)) {
    return res.status(400).json({ status: "error", message: "Invalid conversation ID" });
  }

  const conversation = db.prepare(`
    SELECT id, created_at, last_seen_at
    FROM guest_support_conversations WHERE id = ?
  `).get(conversationId);

  if (!conversation) {
    return res.status(404).json({ status: "error", message: "Conversation not found" });
  }

  try {
    const rows = db.prepare(`
      SELECT id, sender_type, message, image_data, created_at
      FROM guest_support_messages
      WHERE conversation_id = ?
      ORDER BY id ASC
    `).all(conversationId);

    res.json({
      status: "success",
      conversation,
      messages: rows.map(row =>
        formatGuestSupportMessage(row, "/api/admin/guest-support/messages")
      )
    });
  } catch (error) {
    console.error("Admin guest support history error:", error);
    res.status(500).json({ status: "error", message: "Could not load guest chat history" });
  }
});

// Admin marks guest messages as read
app.post("/api/admin/guest-support/conversations/:conversationId/read", requireAdmin, (req, res) => {
  const conversationId = String(req.params.conversationId || "");
  if (!/^[0-9a-f-]{36}$/i.test(conversationId)) {
    return res.status(400).json({ status: "error", message: "Invalid conversation ID" });
  }

  const result = db.prepare(`
    UPDATE guest_support_messages
    SET admin_read_at = CURRENT_TIMESTAMP
    WHERE conversation_id = ? AND sender_type = 'guest' AND admin_read_at IS NULL
  `).run(conversationId);

  res.json({ status: "success", marked_read: result.changes });
});

// Admin replies to a guest conversation
app.post(
  "/api/admin/guest-support/conversations/:conversationId/messages",
  requireAdmin,
  (req, res, next) => {
    const conversationId = String(req.params.conversationId || "");
    if (!/^[0-9a-f-]{36}$/i.test(conversationId)) {
      return res.status(400).json({ status: "error", message: "Invalid conversation ID" });
    }

    const conversation = db.prepare(`
      SELECT id FROM guest_support_conversations WHERE id = ?
    `).get(conversationId);

    if (!conversation) {
      return res.status(404).json({ status: "error", message: "Conversation not found" });
    }

    req.guestSupportConversationId = conversationId;
    next();
  },
  supportUpload.single("image"),
  (req, res) => {
    const message = String(req.body.message || "").trim();
    const file = req.file;

    if ((!message && !file) || message.length > 2000) {
      return res.status(400).json({
        status: "error",
        message: "Enter a message or attach an image. Text limit is 2000 characters."
      });
    }

    try {
      const result = db.prepare(`
        INSERT INTO guest_support_messages
          (conversation_id, sender_type, message, image_data, image_mime, image_name)
        VALUES (?, 'admin', ?, ?, ?, ?)
      `).run(
        req.guestSupportConversationId,
        message,
        file ? file.buffer : null,
        file ? file.mimetype : null,
        file ? file.originalname.slice(0, 255) : null
      );

      const row = db.prepare(`
        SELECT id, sender_type, message, image_data, created_at
        FROM guest_support_messages WHERE id = ?
      `).get(Number(result.lastInsertRowid));

      res.status(201).json({
        status: "success",
        message: formatGuestSupportMessage(row, "/api/admin/guest-support/messages")
      });
    } catch (error) {
      console.error("Admin guest support reply error:", error);
      res.status(500).json({ status: "error", message: "Could not send guest reply" });
    }
  }
);

// Admin image access for guest support messages
app.get("/api/admin/guest-support/messages/:id/image", requireAdmin, (req, res) => {
  const messageId = Number(req.params.id);
  if (!Number.isSafeInteger(messageId) || messageId < 1) {
    return res.status(400).send("Invalid image ID");
  }

  const row = db.prepare(`
    SELECT image_data, image_mime
    FROM guest_support_messages WHERE id = ?
  `).get(messageId);

  if (!row || !row.image_data) {
    return res.status(404).send("Image not found");
  }

  res.set("Content-Type", row.image_mime);
  res.set("Cache-Control", "private, no-store");
  res.send(row.image_data);
});

if (DATA_DIR) {
  app.use("/uploads", express.static(UPLOAD_ROOT));
}

// The original site was built on Windows, where file names are
// case-insensitive: pages link to "order.html" while the file is
// "Order.html", "settings.html" vs "Settings.html", etc. On Linux
// (Render) express.static is case-sensitive, so those links 404 with
// "Cannot GET /order.html". Serve the case-insensitive match instead
// of 404ing, so every original link works unchanged.
const STATIC_ROOT = path.resolve(__dirname, "..");
const staticByLowerCase = new Map();
(function indexStaticFiles(dir, prefix) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "backend-test" || entry.name === ".git" || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    const rel = prefix ? prefix + "/" + entry.name : entry.name;
    if (entry.isDirectory()) indexStaticFiles(full, rel);
    else staticByLowerCase.set(rel.toLowerCase(), full);
  }
})(STATIC_ROOT, "");
app.use((req, res, next) => {
  if (req.method !== "GET") return next();
  const rel = decodeURIComponent(req.path).replace(/^\/+/, "");
  if (!rel) return next();
  const match = staticByLowerCase.get(rel.toLowerCase());
  if (!match) return next();
  // Redirect to the correctly-cased URL instead of serving directly,
  // so the request goes through the normal login checks with the
  // exact file name (serving here would bypass them for odd casings).
  // Only redirect when the casing actually differs — otherwise
  // /Order.html would redirect to itself forever (redirect loop).
  const correctRel = path.relative(STATIC_ROOT, match).split(path.sep).join("/");
  if (correctRel === rel) return next();
  return res.redirect(301, "/" + correctRel);
});

app.use(express.static(path.resolve(__dirname, "..")));

app.listen(PORT, process.env.PORT ? "0.0.0.0" : "127.0.0.1", () => {
  console.log(`API Server running at http://127.0.0.1:${PORT}`);
});
