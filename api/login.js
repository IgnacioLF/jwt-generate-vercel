// CommonJS
const jwt = require("jsonwebtoken");

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "1h";

// Ejemplo simple de "users" en memoria
const USERS = [
  { id: "1", username: "testUser", password: "testerPASSWORD123" }, // solo demo
];

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Método no permitido" });
  }

  try {
    const { username, password } = req.body ?? {};

    if (!username || !password) {
      return res.status(400).json({ error: "Faltan username o password" });
    }

    const user = USERS.find((u) => u.username === username);
    if (!user || user.password !== password) {
      return res.status(401).json({ error: "Credenciales inválidas" });
    }

    // Payload: claims recomendados + licencia fija
    const payload = {
      sub: user.id, // subject: id de usuario
      username: user.username, // dato útil
      licencia: "AAAA", // campo pedido, fijo
      // NOTA: iat y exp los añade jsonwebtoken automáticamente
    };

    // Firmar token (HS256 por defecto). Establecemos expiresIn para la caducidad a 15min
    const token = jwt.sign(payload, JWT_SECRET, {
      algorithm: "HS256",
      expiresIn: JWT_EXPIRES_IN,
    });

    // También podemos devolver info extra (exp timestamp) si se desea
    const decoded = jwt.decode(token, { complete: true });
    const exp = decoded?.payload?.exp ?? null;

    return res.status(200).json({ token, expiresAt: exp });
  } catch (err) {
    console.error("login error", err);
    return res.status(500).json({ error: "Error interno" });
  }
};
