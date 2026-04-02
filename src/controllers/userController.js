const helper = require('../helpers/dbQueryHelper');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const asyncHandler = require('../middleware/asyncHandler');


// ─────────────────────────────────────────────
// Role prefix map — add new roles here as needed
// ─────────────────────────────────────────────
const ROLE_PREFIX_MAP = {
  admin:     'ADM',
  manager:   'MGR',
  staff:     'STF',
  driver:    'DRV',
  accountant: 'ACC',
  supervisor: 'SUP',
  // fallback for any role not listed above
  default:   'EMP',
};

// ─────────────────────────────────────────────
// Generate employee ID
// Format: PREFIX-YEAR-XXXX e.g. ADM-2025-0001
// Uses the first role in the roles array to
// determine the prefix. Increments based on
// the last matching prefix+year ID in the DB.
// ─────────────────────────────────────────────
const generateEmployeeId = async (primaryRoleName) => {
  const year   = new Date().getFullYear();
  const prefix = ROLE_PREFIX_MAP[primaryRoleName?.toLowerCase()] ?? ROLE_PREFIX_MAP.default;
  const pattern = `${prefix}-${year}-%`;

  // Find the last employee ID that matches this prefix and year
  const lastRecord = await helper.selectRecordsWithQuery(
    `SELECT employee_id FROM users 
     WHERE employee_id LIKE ? 
     ORDER BY employee_id DESC 
     LIMIT 1`,
    [pattern]
  );

  let nextNumber = 1;

  if (lastRecord.data && lastRecord.data.length > 0) {
    // Extract the numeric part from e.g. "ADM-2025-0042" → 42
    const lastId    = lastRecord.data[0].employee_id;
    const lastParts = lastId.split('-');
    const lastNum   = parseInt(lastParts[lastParts.length - 1], 10);
    if (!isNaN(lastNum)) {
      nextNumber = lastNum + 1;
    }
  }

  // Pad to 4 digits e.g. 1 → "0001", 42 → "0042"
  const padded = String(nextNumber).padStart(4, '0');

  return `${prefix}-${year}-${padded}`;
};


// ─────────────────────────────────────────────
// @desc    Register a new user
// @route   POST /register
// @access  Private (Admin only)
// ─────────────────────────────────────────────
const registerUser = asyncHandler(async (req, res) => {
  const { firstname, middlename,lastname, phone, email, qualification,status, posted_by, roles = [], permissions = [] } = req.body;

  // Validate required fields
  const validation = helper.checkForNullOrEmpty([
    { name: 'First Name', value: firstname },
    { name: 'Last Name',  value: lastname },
    { name: 'Phone',      value: phone },
    { name: 'Email',      value: email },
  ]);
  if (validation.status === 'error') {
    return res.status(400).json({ status: '400', message: validation.message });
  }

  // At least one role must be provided
  if (!Array.isArray(roles) || roles.length === 0) {
    return res.status(400).json({ status: '400', message: 'At least one role is required' });
  }

  // Check unique email and phone
  const uniqueCheck = await helper.checkUniqueColumn('users', {
    OR: [{ email }, { phone }],
  });
  if (uniqueCheck.status === 'error') {
    return res.status(409).json({ status: '409', message: uniqueCheck.message });
  }

  // Validate all provided role IDs exist and fetch their names
  const rolePlaceholders = roles.map(() => '?').join(',');
  const rolesCheck = await helper.selectRecordsWithQuery(
    `SELECT id, name FROM roles WHERE id IN (${rolePlaceholders})`,
    roles.map(Number)
  );
  if (!rolesCheck.data || rolesCheck.data.length !== roles.length) {
    return res.status(400).json({ status: '400', message: 'One or more role IDs are invalid' });
  }

  // Validate all provided permission IDs exist (if any)
  if (permissions.length > 0) {
    const permPlaceholders = permissions.map(() => '?').join(',');
    const permsCheck = await helper.selectRecordsWithQuery(
      `SELECT id FROM permissions WHERE id IN (${permPlaceholders})`,
      permissions.map(Number)
    );
    if (!permsCheck.data || permsCheck.data.length !== permissions.length) {
      return res.status(400).json({ status: '400', message: 'One or more permission IDs are invalid' });
    }
  }

  // Determine primary role — first role in the array (caller decides priority)
  // rolesCheck.data may not preserve input order so we re-sort by the original roles array
  const rolesById     = Object.fromEntries(rolesCheck.data.map(r => [Number(r.id), r.name]));
  const primaryRoleName = rolesById[Number(roles[0])];

  if (!primaryRoleName) {
    return res.status(400).json({ status: '400', message: 'Could not resolve primary role name' });
  }

  // Generate unique employee ID
  const employeeId = await generateEmployeeId(primaryRoleName);
  const password = 'pass1234'; // Default password — in real app, consider generating a random one and emailing it to the user
  // Hash password
  const salt = await bcrypt.genSalt(10);
  const hashedPassword = await bcrypt.hash(password, salt);

  // Insert user
  const result = await helper.dynamicInsert('users', {
    firstname,
    lastname,
    middlename,
    phone,
    email,
    employee_id: employeeId,
    password:    hashedPassword,
    posted_by:   posted_by ?? 0,
    status,
    qualification
  });
  if (result.status === 'error') {
    return res.status(500).json({ status: '500', message: result.message });
  }

  const newUserId = result.data.id;

  // Assign roles to model_has_roles
  for (const roleId of roles) {
    await helper.dynamicInsert('model_has_roles', {
      role_id:    BigInt(roleId),
      model_id:   BigInt(newUserId),
      model_type: 'users',
    });
  }

  // Assign direct permissions to model_has_permissions (if any)
  for (const permissionId of permissions) {
    await helper.dynamicInsert('model_has_permissions', {
      permission_id: BigInt(permissionId),
      model_id:      BigInt(newUserId),
      model_type:    'users',
    });
  }

  const { password: _, ...userWithoutPassword } = result.data;

  res.status(201).json({
    status:  '201',
    message: 'User registered successfully',
    data:    userWithoutPassword,
  });
});


// ─────────────────────────────────────────────
// @desc    Login user
// @route   POST /login
// @access  Public
// ─────────────────────────────────────────────
const loginUser = asyncHandler(async (req, res) => {
  const { email, password } = req.body;

  // Validate fields
  const validation = helper.checkForNullOrEmpty([
    { name: 'Email',    value: email },
    { name: 'Password', value: password },
  ]);
  if (validation.status === 'error') {
    return res.status(400).json({ status: '400', message: validation.message });
  }

  // Find user by email
  const userResult = await helper.selectRecordsWithCondition('users', { email });
  if (userResult.status === 'error' || userResult.data.length === 0) {
    return res.status(401).json({ status: '401', message: 'Invalid email or password' });
  }

  const user = userResult.data[0];

  // Check if account is active
  if (user.status !== '1') {
    return res.status(403).json({ status: '403', message: 'Account is deactivated. Contact administrator.' });
  }

  // Compare password
  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) {
    return res.status(401).json({ status: '401', message: 'Invalid email or password' });
  }

  // ── Fetch roles ────────────────────────────────────────
  const rolesResult = await helper.selectRecordsWithQuery(`
    SELECT r.id, r.name
    FROM roles r
    INNER JOIN model_has_roles mhr ON mhr.role_id = r.id
    WHERE mhr.model_id = ? AND mhr.model_type = 'users'
    ORDER BY r.name ASC
  `, [user.id]);

  const roles = rolesResult.data ?? [];

  // ── Fetch permissions from roles ───────────────────────
  let permissionsFromRoles = [];
  if (roles.length > 0) {
    const placeholders = roles.map(() => '?').join(',');
    const rolePermsResult = await helper.selectRecordsWithQuery(`
      SELECT DISTINCT p.id, p.name
      FROM permissions p
      INNER JOIN role_has_permissions rhp ON rhp.permission_id = p.id
      WHERE rhp.role_id IN (${placeholders})
      ORDER BY p.name ASC
    `, roles.map(r => r.id));

    permissionsFromRoles = rolePermsResult.data ?? [];
  }

  // ── Fetch direct permissions assigned to user ──────────
  const directPermsResult = await helper.selectRecordsWithQuery(`
    SELECT DISTINCT p.id, p.name
    FROM permissions p
    INNER JOIN model_has_permissions mhp ON mhp.permission_id = p.id
    WHERE mhp.model_id = ? AND mhp.model_type = 'users'
    ORDER BY p.name ASC
  `, [user.id]);

  const directPermissions = directPermsResult.data ?? [];

  // ── Merge and deduplicate all permissions ──────────────
  const permissionMap = new Map();
  [...permissionsFromRoles, ...directPermissions].forEach(p => {
    permissionMap.set(p.id.toString(), p.name);
  });
  const allPermissions = Array.from(permissionMap.values()).sort();

  // ── Generate tokens ────────────────────────────────────
  const accessToken = jwt.sign(
    { id: user.id, email: user.email },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || '15m' }
  );

  const refreshToken = jwt.sign(
    { id: user.id, email: user.email },
    process.env.REFRESH_TOKEN_SECRET,
    { expiresIn: process.env.REFRESH_TOKEN_EXPIRES_IN || '7d' }
  );

  // ── Store refresh token in DB ──────────────────────────
  const refreshTokenExpiry = new Date();
  refreshTokenExpiry.setDate(refreshTokenExpiry.getDate() + 7);

  await helper.dynamicInsert('refresh_tokens', {
    user_id:    user.id,
    token:      refreshToken,
    expires_at: refreshTokenExpiry,
    revoked:    false,
  });

  // ── Send refresh token as httpOnly cookie ──────────────
  res.cookie('refreshToken', refreshToken, {
    httpOnly: true,
    secure:   process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge:   7 * 24 * 60 * 60 * 1000,
  });

  const { password: _, ...userWithoutPassword } = user;

  res.status(200).json({
    status:  '200',
    message: 'Login successful',
    accessToken,
    data: {
      ...userWithoutPassword,
      roles:       roles.map(r => r.name),
      permissions: allPermissions,
    },
  });
});


// ─────────────────────────────────────────────
// @desc    Logout user — revoke refresh token
// @route   POST /logout
// @access  Private
// ─────────────────────────────────────────────
const logoutUser = asyncHandler(async (req, res) => {
  const refreshToken = req.cookies?.refreshToken;

  if (refreshToken) {
    // Revoke the token in the DB
    const tokenResult = await helper.selectRecordsWithCondition('refresh_tokens', {
      token: refreshToken,
    });

    if (tokenResult.status === 'success' && tokenResult.data.length > 0) {
      await helper.dynamicUpdateWithId(
        'refresh_tokens',
        { revoked: true },
        tokenResult.data[0].id
      );
    }
  }

  // Clear the cookie regardless
  res.clearCookie('refreshToken', {
    httpOnly: true,
    secure:   process.env.NODE_ENV === 'production',
    sameSite: 'strict',
  });

  res.status(200).json({ status: '200', message: 'Logged out successfully' });
});


// ─────────────────────────────────────────────
// @desc    Get all users (with their roles)
// @route   GET /
// @access  Private (Admin only)
// ─────────────────────────────────────────────
const getAllUsers = asyncHandler(async (req, res) => {
   const result = await helper.selectRecordsWithQuery(`
  SELECT 
    u.id,
    u.firstname,
    u.lastname,
    u.middlename,
    CONCAT_WS(' ', u.firstname, u.lastname) AS name,
    u.phone,
    u.email,
    u.employee_id,
    u.status,
    u.posted_by,

    -- Roles as JSON array
    CONCAT(
      '[',
      IFNULL(
        GROUP_CONCAT(
          DISTINCT CONCAT('"', r.name, '"') 
          ORDER BY r.name 
          SEPARATOR ','
        ),
        ''
      ),
      ']'
    ) AS roles,

    -- Direct permissions as JSON array
    CONCAT(
      '[',
      IFNULL(
        GROUP_CONCAT(
          DISTINCT CONCAT('"', p.name, '"') 
          ORDER BY p.name 
          SEPARATOR ','
        ),
        ''
      ),
      ']'
    ) AS direct_permissions

  FROM users u

  LEFT JOIN model_has_roles mhr 
    ON mhr.model_id = u.id 
    AND mhr.model_type = 'users'

  LEFT JOIN roles r 
    ON r.id = mhr.role_id

  LEFT JOIN model_has_permissions mhp
    ON mhp.model_id = u.id
    AND mhp.model_type = 'users'

  LEFT JOIN permissions p
    ON p.id = mhp.permission_id

  WHERE u.status IN ('1', '0')

  GROUP BY 
    u.id,
    u.firstname,
    u.lastname,
    u.middlename,
    u.employee_id,
    u.phone,
    u.email,
    u.status,
    u.posted_by
`);

  if (result.status === 'error') {
    return res.status(404).json({ status: '404', message: 'No users found', data: [] });
  }

  res.status(200).json({
    status:  '200',
    message: 'Users retrieved successfully',
    count:   result.count,
    data:    result.data,
  });
});


// ─────────────────────────────────────────────
// @desc    Get single user by ID 
//          → includes roles + permissions per role
//          → includes direct permissions assigned to user
// @route   GET /:id
// @access  Private
// ─────────────────────────────────────────────
const getUserById = asyncHandler(async (req, res) => {
  const { id } = req.params;
  const userId = parseInt(id);

  const result = await helper.selectRecordsWithQuery(`
    SELECT 
      u.id,
      u.firstname,
      u.middlename,
      u.lastname,
      CONCAT_WS(' ', u.firstname, u.lastname) AS name,
      u.employee_id,
      u.phone,
      u.email,
      u.qualification,
      u.status,
      u.posted_by,

      -- Roles + permissions per role (subquery)
      COALESCE(
        (SELECT CONCAT('[',
          GROUP_CONCAT(
            DISTINCT CONCAT(
              '{',
              '"name":"', REPLACE(r.name, '"', '\\"'), '",',
              '"id":', r.id, ',',
              '"permissions":[',
                COALESCE(
                  (SELECT GROUP_CONCAT(
                     DISTINCT CONCAT('"', REPLACE(p.name, '"', '\\"'), '"')
                     ORDER BY p.name SEPARATOR ','
                   )
                   FROM role_has_permissions rhp
                   JOIN permissions p ON p.id = rhp.permission_id
                   WHERE rhp.role_id = r.id),
                  ''
                ),
              ']',
              '}'
            )
            ORDER BY r.name SEPARATOR ','
          ),
        ']')
        FROM model_has_roles mhr
        JOIN roles r ON r.id = mhr.role_id
        WHERE mhr.model_id = u.id AND mhr.model_type = 'users'
        ),
        '[]'
      ) AS roles_json,

      -- Direct permissions (separate subquery)
      COALESCE(
        (SELECT CONCAT('[',
          GROUP_CONCAT(
            DISTINCT CONCAT('"', REPLACE(p.name, '"', '\\"'), '"')
            ORDER BY p.name SEPARATOR ','
          ),
        ']')
        FROM model_has_permissions mhp
        JOIN permissions p ON p.id = mhp.permission_id
        WHERE mhp.model_id = u.id AND mhp.model_type = 'users'
        ),
        '[]'
      ) AS direct_permissions_json

    FROM users u
    WHERE u.id = ?
  `, [userId]);

  if (result.status === 'error' || !result.data?.length) {
    return res.status(404).json({ status: '404', message: 'User not found' });
  }

  const user = result.data[0];

  let roles = [];
  let directPermissions = [];

  try {
    roles = JSON.parse(user.roles_json || '[]');
    directPermissions = JSON.parse(user.direct_permissions_json || '[]');
  } catch (err) {
    console.error('JSON parse error:', err);
  }

  delete user.roles_json;
  delete user.direct_permissions_json;

  res.status(200).json({
    status: '200',
    message: 'User retrieved successfully',
    data: {
      ...user,
      roles,
      direct_permissions: directPermissions
    }
  });
});


// ─────────────────────────────────────────────
// @desc    Update user
// @route   PUT /:id
// @access  Private
// ─────────────────────────────────────────────
// ─────────────────────────────────────────────
// @desc    Update user
// @route   PUT /:id
// @access  Private
// ─────────────────────────────────────────────
const updateUser = asyncHandler(async (req, res) => {
  const { id } = req.params;
  const {
    firstname,
    middlename,
    lastname,
    phone,
    email,
    qualification,
    status,
    roles,
    permissions,
    posted_by
  } = req.body;

  const userId = parseInt(id);

  // ───────────────────────────
  // Check user exists
  // ───────────────────────────
  const existing = await helper.selectRecordsWithCondition('users', { id: userId });

  if (existing.status === 'error' || existing.data.length === 0) {
    return res.status(404).json({ status: '404', message: 'User not found' });
  }

  // ───────────────────────────
  // Check email/phone conflict
  // ───────────────────────────
  if (email || phone) {
    const conflict = await helper.selectRecordsWithQuery(
      `SELECT id FROM users WHERE (email = ? OR phone = ?) AND id != ?`,
      [email ?? '', phone ?? '', userId]
    );

    if (conflict.data && conflict.data.length > 0) {
      return res.status(409).json({
        status: '409',
        message: 'Email or phone already in use by another user'
      });
    }
  }

  // ───────────────────────────
  // Build update payload
  // ───────────────────────────
  const updateData = {};

  if (firstname) updateData.firstname = firstname;
  if (middlename) updateData.middlename = middlename;
  if (lastname)  updateData.lastname  = lastname;
  if (phone)     updateData.phone     = phone;
  if (email)     updateData.email     = email;
  if (qualification) updateData.qualification = qualification;
  if (status !== undefined && status !== null) updateData.status = status;
  if (posted_by) updateData.posted_by = posted_by;

  if (Object.keys(updateData).length > 0) {
    const result = await helper.dynamicUpdateWithId('users', updateData, userId);

    if (result.status === 'error') {
      return res.status(500).json({
        status: '500',
        message: result.message
      });
    }
  }

  // ───────────────────────────
  // 🔥 SYNC ROLES
  // ───────────────────────────
  if (Array.isArray(roles)) {

    // Validate roles exist
    if (roles.length > 0) {
      const placeholders = roles.map(() => '?').join(',');
      const roleCheck = await helper.selectRecordsWithQuery(
        `SELECT id FROM roles WHERE id IN (${placeholders})`,
        roles.map(Number)
      );

      if (!roleCheck.data || roleCheck.data.length !== roles.length) {
        return res.status(400).json({
          status: '400',
          message: 'One or more role IDs are invalid'
        });
      }
    }

    // Remove existing roles
    await helper.selectRecordsWithQuery(
      `DELETE FROM model_has_roles WHERE model_id = ? AND model_type = 'users'`,
      [userId]
    );

    // Insert new roles
    for (const roleId of roles) {
      await helper.dynamicInsert('model_has_roles', {
        role_id:    BigInt(roleId),
        model_id:   BigInt(userId),
        model_type: 'users',
      });
    }
  }

  // ───────────────────────────
  // 🔥 SYNC DIRECT PERMISSIONS
  // ───────────────────────────
  if (Array.isArray(permissions)) {

    if (permissions.length > 0) {
      const placeholders = permissions.map(() => '?').join(',');
      const permCheck = await helper.selectRecordsWithQuery(
        `SELECT id FROM permissions WHERE id IN (${placeholders})`,
        permissions.map(Number)
      );

      if (!permCheck.data || permCheck.data.length !== permissions.length) {
        return res.status(400).json({
          status: '400',
          message: 'One or more permission IDs are invalid'
        });
      }
    }

    // Remove existing direct permissions
    await helper.selectRecordsWithQuery(
      `DELETE FROM model_has_permissions WHERE model_id = ? AND model_type = 'users'`,
      [userId]
    );

    // Insert new permissions
    for (const permissionId of permissions) {
      await helper.dynamicInsert('model_has_permissions', {
        permission_id: BigInt(permissionId),
        model_id:      BigInt(userId),
        model_type:    'users',
      });
    }
  }

  // ───────────────────────────
  // Return updated user
  // ───────────────────────────
  const updatedUser = await helper.selectRecordsWithCondition('users', { id: userId });

  const { password: _, ...userWithoutPassword } = updatedUser.data[0];

  res.status(200).json({
    status:  '200',
    message: 'User updated successfully',
    data:    userWithoutPassword,
  });
});


// ─────────────────────────────────────────────
// @desc    Change password
// @route   PUT /:id/change-password
// @access  Private
// ─────────────────────────────────────────────
const changePassword = asyncHandler(async (req, res) => {
  const { id } = req.params;
  const { currentPassword, newPassword } = req.body;

  const validation = helper.checkForNullOrEmpty([
    { name: 'Current Password', value: currentPassword },
    { name: 'New Password',     value: newPassword },
  ]);
  if (validation.status === 'error') {
    return res.status(400).json({ status: '400', message: validation.message });
  }

  // Prevent reusing the same password
  if (currentPassword === newPassword) {
    return res.status(400).json({ status: '400', message: 'New password must be different from current password' });
  }

  // Get user with password
  const userResult = await helper.selectRecordsWithCondition('users', { id: parseInt(id) });
  if (userResult.status === 'error' || userResult.data.length === 0) {
    return res.status(404).json({ status: '404', message: 'User not found' });
  }

  const user = userResult.data[0];

  // Verify current password
  const isMatch = await bcrypt.compare(currentPassword, user.password);
  if (!isMatch) {
    return res.status(401).json({ status: '401', message: 'Current password is incorrect' });
  }

  // Hash and save new password
  const salt = await bcrypt.genSalt(10);
  const hashedPassword = await bcrypt.hash(newPassword, salt);

  const result = await helper.dynamicUpdateWithId('users', { password: hashedPassword }, parseInt(id));
  if (result.status === 'error') {
    return res.status(500).json({ status: '500', message: result.message });
  }

  // Revoke all existing refresh tokens so user must log in again
  await helper.prisma.refresh_tokens.updateMany({
    where:  { user_id: parseInt(id), revoked: false },
    data:   { revoked: true },
  });

  res.status(200).json({ status: '200', message: 'Password changed successfully. Please log in again.' });
});


// ─────────────────────────────────────────────
// @desc    Deactivate user (soft delete)
// @route   PUT /:id/deactivate
// @access  Private (Admin only)
// ─────────────────────────────────────────────
const deactivateUser = asyncHandler(async (req, res) => {
  const { id } = req.params;

  const existing = await helper.selectRecordsWithCondition('users', { id: parseInt(id) });
  if (existing.status === 'error' || existing.data.length === 0) {
    return res.status(404).json({ status: '404', message: 'User not found' });
  }

  if (existing.data[0].status === '0') {
    return res.status(409).json({ status: '409', message: 'User is already deactivated' });
  }

  const result = await helper.dynamicUpdateWithId('users', { status: '0' }, parseInt(id));
  if (result.status === 'error') {
    return res.status(500).json({ status: '500', message: result.message });
  }

  // Revoke all refresh tokens for this user
  await helper.prisma.refresh_tokens.updateMany({
    where: { user_id: parseInt(id), revoked: false },
    data:  { revoked: true },
  });

  res.status(200).json({ status: '200', message: 'User deactivated successfully' });
});


// ─────────────────────────────────────────────
// @desc    Reactivate user
// @route   PUT /:id/activate
// @access  Private (Admin only)
// ─────────────────────────────────────────────
const activateUser = asyncHandler(async (req, res) => {
  const { id } = req.params;

  const existing = await helper.selectRecordsWithCondition('users', { id: parseInt(id) });
  if (existing.status === 'error' || existing.data.length === 0) {
    return res.status(404).json({ status: '404', message: 'User not found' });
  }

  if (existing.data[0].status === '1') {
    return res.status(409).json({ status: '409', message: 'User is already active' });
  }

  const result = await helper.dynamicUpdateWithId('users', { status: '1' }, parseInt(id));
  if (result.status === 'error') {
    return res.status(500).json({ status: '500', message: result.message });
  }

  res.status(200).json({ status: '200', message: 'User activated successfully' });
});



// ─────────────────────────────────────────────
// @desc    Activate or deactivate a role (kept for backwards compat)
// @route   PUT /api/roles/:id/status
// @access  Admin
// ─────────────────────────────────────────────
const updateUserStatus = asyncHandler(async (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  const validation = helper.checkForNullOrEmpty([
    { name: 'User ID', value: id },
    { name: 'Status', value: status },
  ]);
  if (validation.status === 'error') {
    return res.status(400).json({ status: '400', message: validation.message });
  }

  if (status !== '0' && status !== '1') {
    return res.status(400).json({ status: '400', message: 'Status must be 0 (inactive) or 1 (active)' });
  }

  // const roleIdBig = helper.safeBigInt(id);
  // if (!roleIdBig) {
  //   return res.status(400).json({ status: '400', message: 'Invalid User ID' });
  // }

  const userExists = await helper.selectRecordsWithCondition('users', { id: parseInt(id) });
  if (userExists.data.length === 0) {
    return res.status(404).json({ status: '404', message: 'User not found' });
  }

  if (userExists.data[0].is_system) {
    return res.status(403).json({ status: '403', message: 'Cannot change status of a system user' });
  }

  const result = await helper.dynamicUpdateWithId('users', { status }, parseInt(id));
  if (result.status === 'error') {
    return res.status(500).json({ status: '500', message: result.message });
  }

  const statusText = status === '1' ? 'activated' : 'deactivated';
  res.status(200).json({ status: '200', message: `User ${statusText} successfully`, data: result.data });
});


module.exports = {
  registerUser,
  loginUser,
  logoutUser,
  getAllUsers,
  getUserById,
  updateUser,
  changePassword,
  deactivateUser,
  activateUser,
  updateUserStatus,
};