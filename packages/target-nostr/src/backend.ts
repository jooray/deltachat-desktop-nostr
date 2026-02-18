import { randomBytes, createHash, createCipheriv, createDecipheriv } from 'node:crypto'
import EventEmitter from 'eventemitter3'
import { generateSecretKey, getPublicKey, nip19 } from 'nostr-tools'

type RelayLists = {
  read: string[]
  write: string[]
  dm: string[]
}

type Profile = {
  name?: string
  about?: string
  picture?: string
}

type Account = {
  id: number
  pubkey: string
  sk: Uint8Array | null
  relayLists: RelayLists
  profile: Profile
  signer:
    | { type: 'local' }
    | { type: 'remote'; remotePubkey: string; secret?: string; relays?: string[] }
  configured: boolean
}

type Contact = {
  id: number
  pubkey: string
  petname?: string
  metadata: Profile
  blocked: boolean
}

type Chat = {
  id: number
  members: string[]
  name?: string
  lastUpdated: number
}

type StoredMessage = {
  id: number
  chatId: number
  sender: string
  kind: number
  content: string
  createdAt: number
  tags: string[][]
  state: 'Pending' | 'Delivered' | 'Failed'
  rumorId: string
}

type SendMessageRequest = {
  text?: string
  fileUrl?: string
  mimeType?: string
  replyTo?: string
  subject?: string
  expiresAt?: number
}

type ConfigStore = Map<string, string | number | boolean | null>

type EventPayload =
  | { kind: 'IncomingMsg'; chatId: number; msgId: number }
  | { kind: 'MsgsChanged'; chatId: number }
  | { kind: 'ChatModified'; chatId: number }
  | { kind: 'ContactsChanged' }
  | { kind: 'MsgDelivered'; chatId: number; msgId: number }
  | { kind: 'MsgFailed'; chatId: number; msgId: number }
  | { kind: 'ConnectivityChanged'; online: boolean }
  | { kind: 'AccountsChanged' }

export class NostrBackend {
  private accounts = new Map<number, Account>()
  private contacts = new Map<number, Map<number, Contact>>()
  private chats = new Map<number, Map<number, Chat>>()
  private messages = new Map<number, Map<number, StoredMessage>>()
  private configs = new Map<number, ConfigStore>()
  private selectedAccount: number | null = null
  private contextEmitters = new Map<number, EventEmitter>()
  private idCounters = {
    account: 0,
    contact: 0,
    chat: 0,
    message: 0,
  }
  private globalEmitter = new EventEmitter()

  public rpc = {
    addAccount: this.addAccount.bind(this),
    removeAccount: this.removeAccount.bind(this),
    getAllAccountIds: this.getAllAccountIds.bind(this),
    getAllAccounts: this.getAllAccounts.bind(this),
    getSelectedAccountId: this.getSelectedAccountId.bind(this),
    selectAccount: this.selectAccount.bind(this),
    isConfigured: this.isConfigured.bind(this),
    getAccountInfo: this.getAccountInfo.bind(this),
    startIo: this.startIo.bind(this),
    stopIo: this.stopIo.bind(this),
    maybeNetwork: this.startIo.bind(this),
    getConfig: this.getConfig.bind(this),
    setConfig: this.setConfig.bind(this),
    batchGetConfig: this.batchGetConfig.bind(this),
    batchSetConfig: this.batchSetConfig.bind(this),
    createContact: this.createContact.bind(this),
    deleteContact: this.deleteContact.bind(this),
    blockContact: this.blockContact.bind(this),
    getContact: this.getContact.bind(this),
    getContactsByIds: this.getContactsByIds.bind(this),
    lookupContactIdByAddr: this.lookupContactIdByAddr.bind(this),
    createChatByContactId: this.createChatByContactId.bind(this),
    createGroupChat: this.createGroupChat.bind(this),
    getFullChatById: this.getFullChatById.bind(this),
    getChatlistEntries: this.getChatlistEntries.bind(this),
    setChatName: this.setChatName.bind(this),
    sendMsg: this.sendMsg.bind(this),
    sendReaction: this.sendReaction.bind(this),
    getMessage: this.getMessage.bind(this),
    getMessageListItems: this.getMessageListItems.bind(this),
    deleteMessages: this.deleteMessages.bind(this),
    marknoticedChat: this.marknoticedChat.bind(this),
    acceptChat: async (_accountId: number, _chatId: number) => undefined,
    blockChat: async (accountId: number, chatId: number) =>
      this.markChatBlocked(accountId, chatId),
    deleteChat: this.deleteChat.bind(this),
    getConnectivity: this.getConnectivity.bind(this),
  }

  on(event: EventPayload['kind'], fn: (payload: any) => void) {
    this.globalEmitter.on(event, fn as any)
    return () => this.globalEmitter.off(event, fn as any)
  }

  off(event: EventPayload['kind'], fn: (payload: any) => void) {
    this.globalEmitter.off(event, fn as any)
  }

  getContextEvents(accountId: number) {
    let emitter = this.contextEmitters.get(accountId)
    if (!emitter) {
      emitter = new EventEmitter()
      this.contextEmitters.set(accountId, emitter)
    }
    return emitter
  }

  private emit(accountId: number, payload: EventPayload) {
    const emitter = this.getContextEvents(accountId)
    emitter.emit(payload.kind as any, payload as any)
    this.globalEmitter.emit(payload.kind, payload)
  }

  private nextId(key: keyof typeof this.idCounters) {
    this.idCounters[key] += 1
    return this.idCounters[key]
  }

  private getAccount(accountId: number): Account {
    const account = this.accounts.get(accountId)
    if (!account) {
      throw new Error(`Account ${accountId} not found`)
    }
    return account
  }

  private ensureContactMap(accountId: number) {
    if (!this.contacts.has(accountId)) {
      this.contacts.set(accountId, new Map())
    }
    return this.contacts.get(accountId)!
  }

  private ensureChatMap(accountId: number) {
    if (!this.chats.has(accountId)) {
      this.chats.set(accountId, new Map())
    }
    return this.chats.get(accountId)!
  }

  private ensureMessageMap(accountId: number) {
    if (!this.messages.has(accountId)) {
      this.messages.set(accountId, new Map())
    }
    return this.messages.get(accountId)!
  }

  private ensureConfig(accountId: number) {
    if (!this.configs.has(accountId)) {
      this.configs.set(accountId, new Map())
    }
    return this.configs.get(accountId)!
  }

  private decodePubkey(addr: string) {
    try {
      const decoded = nip19.decode(addr)
      if (decoded.type === 'npub' || decoded.type === 'nprofile') {
        return decoded.data as string
      }
    } catch (_err) {
      // fall through
    }
    return addr
  }

  private rumorId(rumor: { createdAt: number; content: string; tags: string[][]; kind: number }) {
    const encoded = JSON.stringify(rumor)
    return createHash('sha256').update(encoded).digest('hex')
  }

  // RPC methods

  private async addAccount(opts?: {
    remoteSignerPubkey?: string
    relayHints?: string[]
    name?: string
    about?: string
    picture?: string
  }) {
    const id = this.nextId('account')
    const sk = opts?.remoteSignerPubkey ? null : generateSecretKey()
    const pubkey = opts?.remoteSignerPubkey
      ? opts.remoteSignerPubkey
      : getPublicKey(sk!)
    const account: Account = {
      id,
      pubkey,
      sk,
      relayLists: {
        read: opts?.relayHints ?? [],
        write: opts?.relayHints ?? [],
        dm: opts?.relayHints ?? [],
      },
      profile: {
        name: opts?.name,
        about: opts?.about,
        picture: opts?.picture,
      },
      signer: opts?.remoteSignerPubkey
        ? { type: 'remote', remotePubkey: opts.remoteSignerPubkey, relays: opts?.relayHints }
        : { type: 'local' },
      configured: true,
    }
    this.accounts.set(id, account)
    this.configs.set(id, new Map())
    this.emit(id, { kind: 'AccountsChanged' })
    return id
  }

  private async removeAccount(accountId: number) {
    this.accounts.delete(accountId)
    this.contacts.delete(accountId)
    this.chats.delete(accountId)
    this.messages.delete(accountId)
    this.contextEmitters.delete(accountId)
    if (this.selectedAccount === accountId) {
      this.selectedAccount = null
    }
    this.emit(accountId, { kind: 'AccountsChanged' })
  }

  private async getAllAccountIds() {
    return Array.from(this.accounts.keys())
  }

  private async getAllAccounts() {
    return Array.from(this.accounts.values()).map(a => ({
      id: a.id,
      addr: nip19.npubEncode(a.pubkey),
      name: a.profile.name ?? '',
    }))
  }

  private async selectAccount(accountId: number) {
    this.getAccount(accountId)
    this.selectedAccount = accountId
  }

  private async getSelectedAccountId() {
    return this.selectedAccount
  }

  private async isConfigured(accountId: number) {
    return this.getAccount(accountId).configured
  }

  private async getAccountInfo(accountId: number) {
    const account = this.getAccount(accountId)
    return {
      id: account.id,
      addr: nip19.npubEncode(account.pubkey),
      displayname: account.profile.name ?? nip19.npubEncode(account.pubkey),
      profileImage: account.profile.picture ?? null,
      status: account.profile.about ?? '',
    }
  }

  private async startIo(accountId: number) {
    this.getAccount(accountId)
    this.emit(accountId, { kind: 'ConnectivityChanged', online: true })
  }

  private async stopIo(accountId: number) {
    this.getAccount(accountId)
    this.emit(accountId, { kind: 'ConnectivityChanged', online: false })
  }

  private async getConnectivity(_accountId: number) {
    return { state: 'Online', relays: [] }
  }

  private async getConfig(accountId: number, key: string) {
    const cfg = this.ensureConfig(accountId)
    return cfg.get(key) ?? null
  }

  private async setConfig(
    accountId: number,
    key: string,
    value: string | number | boolean | null
  ) {
    const cfg = this.ensureConfig(accountId)
    cfg.set(key, value)
    if (key === 'displayname') {
      const account = this.getAccount(accountId)
      account.profile.name = typeof value === 'string' ? value : account.profile.name
      this.emit(accountId, { kind: 'ChatModified', chatId: -1 })
    }
  }

  private async batchGetConfig(accountId: number, keys: string[]) {
    const cfg = this.ensureConfig(accountId)
    const result: Record<string, string | number | boolean | null> = {}
    keys.forEach(k => (result[k] = cfg.get(k) ?? null))
    return result
  }

  private async batchSetConfig(
    accountId: number,
    kv: Record<string, string | number | boolean | null>
  ) {
    const cfg = this.ensureConfig(accountId)
    Object.entries(kv).forEach(([k, v]) => cfg.set(k, v))
  }

  private async createContact(accountId: number, addr: string, displayName?: string) {
    this.getAccount(accountId)
    const map = this.ensureContactMap(accountId)
    const pubkey = this.decodePubkey(addr)
    const id = this.nextId('contact')
    map.set(id, {
      id,
      pubkey,
      petname: displayName,
      metadata: { name: displayName },
      blocked: false,
    })
    this.emit(accountId, { kind: 'ContactsChanged' })
    return id
  }

  private async deleteContact(accountId: number, contactId: number) {
    const map = this.ensureContactMap(accountId)
    map.delete(contactId)
    this.emit(accountId, { kind: 'ContactsChanged' })
  }

  private async blockContact(accountId: number, contactId: number) {
    const contact = this.ensureContactMap(accountId).get(contactId)
    if (contact) {
      contact.blocked = true
      this.emit(accountId, { kind: 'ContactsChanged' })
    }
  }

  private async lookupContactIdByAddr(accountId: number, addr: string) {
    const pubkey = this.decodePubkey(addr)
    const map = this.ensureContactMap(accountId)
    for (const contact of map.values()) {
      if (contact.pubkey === pubkey) return contact.id
    }
    return null
  }

  private async getContact(accountId: number, contactId: number) {
    const contact = this.ensureContactMap(accountId).get(contactId)
    if (!contact) throw new Error('contact not found')
    return {
      id: contact.id,
      address: nip19.npubEncode(contact.pubkey),
      displayName: contact.petname ?? contact.metadata.name ?? contact.pubkey,
      authName: contact.metadata.name ?? null,
      profileImage: contact.metadata.picture ?? null,
      status: contact.metadata.about ?? '',
      isVerified: true,
      blocked: contact.blocked,
    }
  }

  private async getContactsByIds(accountId: number, ids: number[]) {
    const map = this.ensureContactMap(accountId)
    return ids
      .map(id => map.get(id))
      .filter((c): c is Contact => Boolean(c))
      .map(c => ({
        id: c.id,
        address: nip19.npubEncode(c.pubkey),
        displayName: c.petname ?? c.metadata.name ?? c.pubkey,
        authName: c.metadata.name ?? null,
        profileImage: c.metadata.picture ?? null,
        status: c.metadata.about ?? '',
        isVerified: true,
        blocked: c.blocked,
      }))
  }

  private ensureChatForParticipants(accountId: number, members: string[], name?: string) {
    const chatMap = this.ensureChatMap(accountId)
    const existing = Array.from(chatMap.values()).find(chat => {
      const a = [...chat.members].sort().join(',')
      const b = [...members].sort().join(',')
      return a === b
    })
    if (existing) return existing.id
    const id = this.nextId('chat')
    chatMap.set(id, { id, members: [...members], name, lastUpdated: Date.now() })
    this.emit(accountId, { kind: 'ChatModified', chatId: id })
    return id
  }

  private async createChatByContactId(accountId: number, contactId: number) {
    const account = this.getAccount(accountId)
    const contact = this.ensureContactMap(accountId).get(contactId)
    if (!contact) throw new Error('contact not found')
    return this.ensureChatForParticipants(accountId, [account.pubkey, contact.pubkey])
  }

  private async createGroupChat(accountId: number, name: string, contacts: number[]) {
    const account = this.getAccount(accountId)
    const map = this.ensureContactMap(accountId)
    const members = contacts
      .map(id => map.get(id))
      .filter((c): c is Contact => Boolean(c))
      .map(c => c.pubkey)
    members.push(account.pubkey)
    return this.ensureChatForParticipants(accountId, members, name)
  }

  private async getFullChatById(accountId: number, chatId: number) {
    const chat = this.ensureChatMap(accountId).get(chatId)
    if (!chat) throw new Error('chat not found')
    return {
      id: chat.id,
      name: chat.name ?? 'Direct chat',
      isGroup: chat.members.length > 2,
      members: chat.members.map(pk => ({ pubkey: pk })),
    }
  }

  private async getChatlistEntries(accountId: number, _query?: any) {
    const chatMap = this.ensureChatMap(accountId)
    return Array.from(chatMap.values()).map(chat => ({
      id: chat.id,
      name: chat.name ?? 'Chat',
      freshCnt: 0,
      lastUpdate: chat.lastUpdated,
    }))
  }

  private async setChatName(accountId: number, chatId: number, name: string) {
    const chat = this.ensureChatMap(accountId).get(chatId)
    if (chat) {
      chat.name = name
      chat.lastUpdated = Date.now()
      this.emit(accountId, { kind: 'ChatModified', chatId })
    }
  }

  private async markChatBlocked(_accountId: number, _chatId: number) {
    // NIP-17 has no explicit block; rely on contact block list
  }

  private async deleteChat(accountId: number, chatId: number) {
    this.ensureChatMap(accountId).delete(chatId)
    this.emit(accountId, { kind: 'ChatModified', chatId })
  }

  private async marknoticedChat(accountId: number, chatId: number) {
    this.emit(accountId, { kind: 'MsgsChanged', chatId })
  }

  private giftWrap(
    rumor: { createdAt: number; content: string; tags: string[][]; kind: number },
    recipient: string
  ) {
    const symmetricKey = randomBytes(32)
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', symmetricKey, iv)
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify(rumor), 'utf8'),
      cipher.final(),
    ])
    const authTag = cipher.getAuthTag()
    return {
      recipient,
      rumorId: this.rumorId(rumor),
      sealed: {
        iv: iv.toString('base64'),
        authTag: authTag.toString('base64'),
        ciphertext: ciphertext.toString('base64'),
        key: symmetricKey.toString('base64'),
      },
    }
  }

  private unwrapGift(sealed: {
    iv: string
    authTag: string
    ciphertext: string
    key: string
  }) {
    const key = Buffer.from(sealed.key, 'base64')
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv, 'base64'))
    decipher.setAuthTag(Buffer.from(sealed.authTag, 'base64'))
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(sealed.ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8')
    return JSON.parse(plaintext)
  }

  private async persistMessage(
    accountId: number,
    chatId: number,
    sender: string,
    rumor: { kind: number; content: string; tags: string[][]; createdAt: number },
    state: StoredMessage['state']
  ) {
    const map = this.ensureMessageMap(accountId)
    const id = this.nextId('message')
    const stored: StoredMessage = {
      id,
      chatId,
      sender,
      kind: rumor.kind,
      content: rumor.content,
      createdAt: rumor.createdAt,
      tags: rumor.tags,
      state,
      rumorId: this.rumorId({
        kind: rumor.kind,
        content: rumor.content,
        tags: rumor.tags,
        createdAt: rumor.createdAt,
      }),
    }
    map.set(id, stored)
    return stored
  }

  private async sendMsg(accountId: number, chatId: number, msg: SendMessageRequest) {
    const account = this.getAccount(accountId)
    const chat = this.ensureChatMap(accountId).get(chatId)
    if (!chat) throw new Error('chat not found')
    const createdAt = Math.floor(Date.now() / 1000)
    const tags: string[][] = chat.members.map(pk => ['p', pk])
    if (msg.replyTo) tags.push(['e', msg.replyTo])
    if (msg.subject) tags.push(['subject', msg.subject])
    if (msg.expiresAt) tags.push(['expiration', `${msg.expiresAt}`])
    const content =
      msg.fileUrl && msg.mimeType
        ? JSON.stringify({ url: msg.fileUrl, mimeType: msg.mimeType })
        : msg.text ?? ''
    const rumor = {
      kind: msg.fileUrl ? 15 : 14,
      content,
      tags,
      createdAt,
    }

    // gift wrap for each member, store delivered immediately
    chat.members.forEach(recipient => {
      const wrapped = this.giftWrap(rumor, recipient)
      // In a full implementation we'd publish wrapped; here we unwrap locally
      const unwrapped = this.unwrapGift(wrapped.sealed)
      this.persistMessage(accountId, chatId, account.pubkey, unwrapped, 'Delivered')
    })
    chat.lastUpdated = Date.now()
    const stored = await this.persistMessage(
      accountId,
      chatId,
      account.pubkey,
      rumor,
      'Delivered'
    )
    this.emit(accountId, { kind: 'IncomingMsg', chatId, msgId: stored.id })
    this.emit(accountId, { kind: 'MsgsChanged', chatId })
    this.emit(accountId, { kind: 'MsgDelivered', chatId, msgId: stored.id })
    return stored.id
  }

  private async sendReaction(accountId: number, msgId: number, emoji: string[]) {
    const message = this.ensureMessageMap(accountId).get(msgId)
    if (!message) throw new Error('message not found')
    const chatId = message.chatId
    const tags = [['e', message.rumorId]]
    emoji.forEach(e => tags.push(['emoji', e]))
    const rumor = {
      kind: 7,
      content: emoji.join(''),
      tags,
      createdAt: Math.floor(Date.now() / 1000),
    }
    const account = this.getAccount(accountId)
    await this.persistMessage(accountId, chatId, account.pubkey, rumor, 'Delivered')
    this.emit(accountId, { kind: 'MsgsChanged', chatId })
  }

  private async getMessage(accountId: number, msgId: number) {
    const map = this.ensureMessageMap(accountId)
    const msg = map.get(msgId)
    if (!msg) throw new Error('message not found')
    return msg
  }

  private async getMessageListItems(
    accountId: number,
    chatId: number,
    opts?: { fromId?: number; limit?: number }
  ) {
    const map = this.ensureMessageMap(accountId)
    const list = Array.from(map.values()).filter(m => m.chatId === chatId)
    list.sort((a, b) => a.id - b.id)
    const startIndex = opts?.fromId
      ? list.findIndex(m => m.id === opts.fromId)
      : 0
    const slice = list.slice(startIndex, opts?.limit ? startIndex + opts.limit : undefined)
    return slice.map(m => ({
      id: m.id,
      chatId: m.chatId,
      state: m.state,
      fromId: m.sender,
      timestamp: m.createdAt,
      text: m.content,
      kind: m.kind,
    }))
  }

  private async deleteMessages(accountId: number, msgIds: number[]) {
    const map = this.ensureMessageMap(accountId)
    msgIds.forEach(id => map.delete(id))
    this.emit(accountId, { kind: 'MsgsChanged', chatId: -1 })
  }
}

export function createNostrBackend() {
  return new NostrBackend()
}
