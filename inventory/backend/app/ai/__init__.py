"""AI agent layer: LangGraph team + RAG + LangChain tools over the server's own (read-only) data.

Rules carried over from the rest of the server: every number comes from SQL/code through a tool, the model only
chooses which tool to call and words the answer; tools never write, and a finding's status is never changed here.
"""
