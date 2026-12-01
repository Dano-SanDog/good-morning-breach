export function ProjectCredit() {
  return (
    <div className="project-credit">
      <p><strong>Community Inspired. Security Driven. AI Powered.</strong></p>
      <p>Concept: SD CyberCon workshop participants. Templates and guidance: Jim Manico, Manicode Security. Application development and maintenance: Dan Beaulieu (Dano-SanDog).</p>
      <p>AI-assisted development with GitHub Copilot and Visual Studio Code.</p>
    </div>
  );
}

export function About() {
  return (
    <details className="project-about">
      <summary>About Good Morning Breach</summary>
      <p>The concept was crowdsourced by participants attending a two-hour AI project development workshop at SD CyberCon, led by Jim Manico. Jim Manico was not the sole originator of the idea.</p>
      <p>Jim Manico of Manicode Security provided workshop instruction and foundational project templates covering application architecture, security requirements, project planning, and responsible and ethical data collection.</p>
      <p>Dan Beaulieu (Dano-SanDog) developed the functional application, including implementation, enhancements, technical decision-making, testing, troubleshooting, deployment, and ongoing maintenance.</p>
      <p>
        <a href="https://github.com/Ahdoga/good-morning-breach" rel="noopener noreferrer">Original upstream repository</a>
        {" | "}
        <a href="https://github.com/Dano-SanDog/good-morning-breach" rel="noopener noreferrer">Current implementation and project credits</a>
      </p>
    </details>
  );
}
