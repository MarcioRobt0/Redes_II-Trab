# R-UDP vs TCP: Transferência Confiável de Arquivos sobre UDP

Implementação de um protocolo **R-UDP (Reliable UDP, Stop-and-Wait)** com retransmissão e comparação de desempenho com o **TCP** na transferência de arquivos via **HTTP/1.1 GET**. O ambiente roda em containers Docker com um **servidor DNS próprio** e simula latência e perda de pacotes com tc (netem). Os testes são automatizados e as métricas da aplicação são validadas contra capturas de pacotes (tcpdump/tshark).

**Tecnologias:** Python, sockets UDP/TCP, HTTP/1.1, Docker Compose, tc/netem, tcpdump/tshark, pandas, matplotlib, Bash

> Projeto acadêmico desenvolvido na disciplina Redes II, no curso de Sistemas de Informação da UFPI.

## 📋 Descrição

O cliente resolve o nome `www.redes.ufpi` no servidor DNS local e pede um arquivo ao servidor com uma requisição HTTP/1.1 GET, por dois caminhos:

- **HTTP sobre TCP**: mini-servidor HTTP/1.1 sobre TCP, usado como referência (baseline).
- **HTTP sobre R-UDP**: a mesma requisição sobre UDP, com confiabilidade implementada na aplicação (Stop-and-Wait, ACKs, números de sequência, checksum e retransmissão por timeout).
- **DNS local**: servidor UDP próprio que lê um arquivo de zona (`dns_server/hosts.txt`, registros do tipo A). O cliente faz timeout e retentativas.
- **Identificação**: requisições, respostas e pacotes R-UDP carregam um token `X-Custom-Auth` (hash SHA-256).

Os testes rodam em **3 cenários**, com 15 execuções cada:
- **Cenário A**: 0% de perda, 10 ms de latência
- **Cenário B**: 5% de perda, 50 ms de latência
- **Cenário C**: 10% de perda, 100 ms de latência

**Saída**: métricas de throughput, tempo de transferência e discrepância entre aplicação e rede, além de gráficos comparativos.

## 🏗️ Arquitetura

| Container | IP | Função |
|---|---|---|
| `redes_dns` | 172.20.0.12 | Servidor DNS local (UDP 5353) |
| `redes_server` | 172.20.0.10 | Servidor HTTP sobre TCP (5001) e sobre R-UDP (9000) |
| `redes_client` | 172.20.0.11 | Clientes, testes automatizados, tc e tcpdump |

## 🚀 Como Usar

### Pré-requisitos

```bash
docker --version         # Docker 20.10+
docker compose --version # Docker Compose 2.0+
```

### 1. Iniciar o ambiente

```bash
# Clone o repositório
git clone https://github.com/MarcioRobt0/Redes_II-Trab.git
cd Redes_II-Trab

# Build e suba os containers
docker compose build
docker compose up -d

# Verifique se os três estão rodando
docker compose ps
```

### 2. Rodar os testes (todos os cenários)

```bash
docker compose exec redes_client bash /app/rodar_testes.sh
```

### 3. Gerar relatório e gráficos

```bash
# Gera CSV consolidado + gráficos PNG
docker compose exec redes_client bash /app/gerar_relatorio_completo.sh
```

Os testes gravam logs e capturas em `tests/<tamanho>/` (ex.: `tests/1MB/`), conforme o arquivo de teste usado. O relatório lê dessa pasta; para outro tamanho, passe-o como argumento (`bash /app/gerar_relatorio_completo.sh 512KB`).

**Saída**:
```
logs/dados/metricas_<tamanho>.csv            ← tabela com todas as métricas
graficos_resultado/<tamanho>/
  ├─ grafico1_throughput_medio.png
  ├─ grafico2_tempo_transferencia.png
  ├─ grafico3_discrepancia_app_rede.png
  └─ tabela_resumo_estatistico.png
```

## 📁 Estrutura do Projeto

```
.
├── rudp_client.py              # Cliente HTTP sobre R-UDP (envia GET, registra métricas)
├── rudp_server.py              # Servidor HTTP sobre R-UDP (sequência, ACK, retransmissão)
├── tcp_client.py               # Cliente HTTP sobre TCP (baseline)
├── tcp_server.py               # Mini-servidor HTTP/1.1 sobre TCP
├── dns_client.py               # Resolução de nomes no DNS local (timeout + retentativas)
├── dns_server/                 # Servidor DNS local (dns_server.py, hosts.txt, Dockerfile)
├── gerar_arquivo_teste.py      # Gera o arquivo de teste (payload) e mostra o MD5
├── rodar_testes.sh             # Orquestrador dos testes (15 execuções por cenário)
├── validacao_cruzada.py        # Correlaciona métricas da aplicação e da rede (tshark)
├── gerar_graficos.py           # Gera os gráficos PNG a partir do CSV
├── gerar_relatorio_completo.sh # Pipeline completo (validação + gráficos)
├── limpar_ambiente.sh          # Limpa logs e pcaps e reinicia o servidor
├── docker-compose.yml          # Orquestração dos 3 containers
└── Dockerfile                  # Imagem base (Python 3, pandas, matplotlib, tcpdump)
```

Pastas de logs, capturas `.pcap`, arquivos recebidos e gráficos são geradas na execução.

## 🔧 Comandos Úteis

| Comando | Descrição |
|---------|-----------|
| `docker compose up -d` | Inicia os containers em background |
| `docker compose down` | Para e remove os containers |
| `docker compose logs redes_client` | Exibe os logs do cliente |
| `docker compose logs redes_dns` | Exibe os logs do servidor DNS |
| `docker compose exec redes_client bash` | Shell interativo no cliente |
| `bash limpar_ambiente.sh` | Limpa logs e pcaps e reinicia o servidor |

## 👤 Autor
<table>
  <tr>
    <td align="center">
      <a href="https://github.com/MarcioRobt0">
        <img src="https://github.com/MarcioRobt0.png" width="100px;" alt="Foto de Márcio Roberto"/><br>
        <sub><b>Márcio Roberto de Brito Rodrigues</b></sub>
      </a>
    </td>
  </tr>
</table>
