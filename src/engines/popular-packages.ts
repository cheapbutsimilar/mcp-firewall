/**
 * Small curated lists of high-value package names that typosquatters imitate.
 * Deliberately short: this is a tripwire, not a registry mirror.
 */
export const POPULAR_NPM: string[] = [
  'react', 'react-dom', 'lodash', 'express', 'axios', 'chalk', 'commander', 'debug', 'request', 'moment', 'webpack',
  'typescript', 'eslint', 'prettier', 'jquery', 'underscore', 'async', 'bluebird', 'yargs', 'minimist', 'mkdirp',
  'rimraf', 'dotenv', 'body-parser', 'mongoose', 'mongodb', 'mysql', 'redis', 'socket.io', 'jsonwebtoken', 'bcrypt',
  'bcryptjs', 'nodemon', 'puppeteer', 'playwright', 'cheerio', 'node-fetch', 'cross-env', 'electron', 'discord.js',
  'openai', 'langchain', 'inquirer', 'colors', 'fs-extra', 'semver', 'tslib', 'classnames', 'prop-types', 'redux',
  'tailwindcss', 'postcss', 'autoprefixer', 'rollup', 'esbuild', 'mocha', 'vitest', 'sequelize', 'passport',
  'nodemailer', 'ethers', 'sharp', 'winston', 'fastify', 'graphql', 'firebase', 'aws-sdk', 'stripe', 'twilio',
  'js-yaml', 'cross-spawn', 'execa', 'shelljs', 'husky', 'lint-staged', 'ts-node', 'nanoid', 'date-fns', 'dayjs',
  'formik', 'styled-components', 'chart.js', 'eventemitter3', 'event-stream', 'ua-parser-js', 'ansi-styles',
  'strip-ansi', 'supports-color', 'form-data', 'helmet', 'morgan', 'multer', 'validator', 'marked', 'handlebars',
  'mustache', 'http-proxy', 'websocket', 'solana-web3.js', 'web3-utils', 'hardhat', 'truffle', 'fastmcp',
];

/** Real packages that happen to sit one edit away from a popular name. */
export const KNOWN_LEGIT_NPM: string[] = [
  'preact', 'color', 'colord', 'nuxt', 'vuex', 'chai', 'yarn', 'mysql2', 'requests', 'lodash-es', 'validate',
  'commando', 'electrode', 'marker', 'async-es', 'expresso', 'reactn', 'mocha-ui', 'web3-util',
];

export const POPULAR_NPM_SCOPES: string[] = [
  '@modelcontextprotocol', '@anthropic-ai', '@babel', '@types', '@angular', '@aws-sdk', '@google-cloud', '@openai',
  '@langchain', '@vercel', '@nestjs', '@microsoft', '@azure', '@playwright', '@typescript-eslint', '@solana',
];

export const POPULAR_PYPI: string[] = [
  'requests', 'numpy', 'pandas', 'urllib3', 'boto3', 'botocore', 'setuptools', 'pyyaml', 'cryptography', 'django',
  'flask', 'fastapi', 'pydantic', 'sqlalchemy', 'pillow', 'scipy', 'matplotlib', 'tensorflow', 'torch',
  'transformers', 'beautifulsoup4', 'selenium', 'pytest', 'jinja2', 'click', 'colorama', 'aiohttp', 'httpx',
  'openai', 'anthropic', 'langchain', 'scikit-learn', 'python-dateutil', 'certifi', 'charset-normalizer', 'attrs',
  'packaging', 'wheel', 'virtualenv', 'psycopg2', 'pymongo', 'redis', 'celery', 'gunicorn', 'uvicorn', 'paramiko',
  'pyjwt', 'python-dotenv', 'typer', 'black', 'flake8', 'pylint', 'opencv-python', 'scrapy', 'discord.py',
  'telethon', 'pycryptodome', 'psutil', 'pyinstaller', 'tornado', 'starlette', 'websockets', 'protobuf', 'grpcio',
  'fastmcp', 'tiktoken', 'huggingface-hub', 'playwright', 'httplib2', 'simplejson', 'markdown', 'pygments',
  'docker', 'kubernetes', 'ansible', 'spacy', 'keras', 'xgboost', 'lightgbm', 'web3',
];

export const KNOWN_LEGIT_PYPI: string[] = ['request', 'scapy', 'attr', 'clicky', 'torchx', 'numpyro', 'web3py'];
