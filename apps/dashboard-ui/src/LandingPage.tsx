export default function LandingPage() {
  return (
    <div style={{ textAlign: "center", padding: "60px" }}>
      <h1 style={{ fontSize: "40px" }}>Security Fabric SaaS</h1>
      <p style={{ fontSize: "18px", color: "gray" }}>
        AI-powered phishing detection platform for modern businesses
      </p>

      <h2 style={{ marginTop: "40px" }}>Pricing</h2>

      <div style={{
        display: "flex",
        justifyContent: "center",
        gap: "30px",
        marginTop: "30px"
      }}>
        <div style={{ border: "1px solid #ddd", padding: "20px", width: "200px" }}>
          <h3>Basic</h3>
          <p>$19/month</p>
        </div>

        <div style={{ border: "2px solid black", padding: "20px", width: "200px" }}>
          <h3>Pro</h3>
          <p>$199/month</p>
        </div>

        <div style={{ border: "1px solid #ddd", padding: "20px", width: "200px" }}>
          <h3>Enterprise</h3>
          <p>$499/month</p>
        </div>
      </div>
    </div>
  );
}
