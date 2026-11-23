#!/usr/bin/env node
// MCP entry point. stdout carries the protocol: never console.log here.
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { createServer } from "./server.js";

serveStdio(() => createServer());
