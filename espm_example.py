from vectorhunt_ai.agents import ESPMAgent

if __name__ == "__main__":
    target = "example.com"
    agent = ESPMAgent(target)
    report = agent.run()
    print(report)
