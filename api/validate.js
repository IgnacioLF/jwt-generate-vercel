const jwt = require("jsonwebtoken");

const JWT_SECRET = process.env.JWT_SECRET;

module.exports = (req, res) => {
  // Permitir también una comprobación por POST si quieres; aquí usamos GET
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Método no permitido" });
  }

  try {
    const auth = req.headers.authorization || "";
    if (!auth.startsWith("Bearer ")) {
      return res
        .status(401)
        .json({ error: "Authorization header faltante o mal formado" });
    }

    const token = auth.split(" ")[1];

    // Verificamos firma y expiración, forzando algoritmo HS256 para evitar "alg none" etc.
    const options = { algorithms: ["HS256"] };

    jwt.verify(token, JWT_SECRET, options, (err, payload) => {
      if (err) {
        // err.name puede ser 'TokenExpiredError', 'JsonWebTokenError', etc.
        if (err.name === "TokenExpiredError") {
          return res.status(401).json({ error: "Token expirado" });
        }
        return res.status(401).json({ error: "Token inválido" });
      }

      // Si llegó aquí, token válido y no modificado
      // Devolver lo que quieras (claims, licencia, etc.)
      return res.status(200).json({
        valid: true,
        payload, // contiene sub, username, licencia, iat, exp...
      });
    });
  } catch (err) {
    console.error("validate error", err);
    return res.status(500).json({ error: "Error interno" });
  }
};
