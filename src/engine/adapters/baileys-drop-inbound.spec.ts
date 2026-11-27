import { BufferJSON } from '@whiskeysockets/baileys';
import type { Chat, WAMessage, WASocket } from '@whiskeysockets/baileys';
import { DataSource } from 'typeorm';
import { BaileysEvents, type BaileysEventsHost } from './baileys-events';
import { BaileysHistory, type BaileysHistoryHost } from './baileys-history';
import { BaileysSessionStore } from './baileys-session-store';
import { BaileysStoredMessage } from './baileys-stored-message.entity';
import { BaileysMessageStoreService } from './baileys-message-store.service';
import { isDroppedEphemeral } from './inbound-media-cap';
import { Session, SessionStatus } from '../../modules/session/entities/session.entity';
import { createLogger } from '../../common/services/logger.service';
import { ConcurrencyLimiter } from '../../common/utils/concurrency-limiter';

type Lib = Awaited<ReturnType<BaileysEventsHost['loadLib']>>;

/**
 * ElectroPrep fork: DROP_INBOUND_MESSAGES on the Baileys engine. The projector drops what people send before any side
 * effect; the adapter must not keep, fetch or announce it either: no copy in `baileys_stored_messages`, no media
 * download, no preview text, no edit, reaction, poll vote or RSVP. The account's own messages and changes go on as
 * before. The real events handler runs over the real message store on in-memory SQLite.
 */
const lib = {
  normalizeMessageContent: (c: unknown) => c,
  extractMessageContent: (c: unknown) => c,
  getContentType: (c: Record<string, unknown> | undefined) =>
    Object.keys(c ?? {}).find(k => k === 'conversation' || k.endsWith('Message')),
  BufferJSON,
  proto: {
    Message: {
      SecretEncryptedMessage: { SecretEncType: { UNKNOWN: 0, EVENT_EDIT: 1, MESSAGE_EDIT: 2 } },
      ProtocolMessage: { Type: { REVOKE: 0, MESSAGE_EDIT: 14 } },
      decode: (bytes: Uint8Array): unknown => JSON.parse(Buffer.from(bytes).toString()),
    },
  },
  downloadMediaMessage: jest.fn(),
} as unknown as Lib;

const group = '120363000000000001@g.us';
const author = '39900313301142@lid';
const self = '6280000000000@s.whatsapp.net';

/** Waits for `condition` between event-loop turns and fails at the deadline instead of hanging. */
async function until(condition: () => boolean, what: string, ms = 5_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${what}`);
    await new Promise(resolve => setImmediate(resolve));
  }
}

const received = (id: string, inner: Record<string, unknown>, key: Record<string, unknown> = {}): WAMessage => ({
  key: { id, remoteJid: group, participant: author, fromMe: false, ...key },
  messageTimestamp: 1_786_000_000,
  pushName: 'Ion Popescu',
  message: inner,
});
const own = { participant: undefined, fromMe: true };
const text = (id: string, body: string, key: Record<string, unknown> = {}): WAMessage =>
  received(id, { extendedTextMessage: { text: body } }, key);
const edit = (id: string, target: string, body: string, key: Record<string, unknown> = {}): WAMessage =>
  received(id, { protocolMessage: { type: 14, key: { id: target }, editedMessage: { conversation: body } } }, key);
const reaction = (id: string, target: string, emoji: string, key: Record<string, unknown> = {}): WAMessage =>
  received(id, { reactionMessage: { key: { id: target, remoteJid: group }, text: emoji } }, key);

describe('DROP_INBOUND_MESSAGES on the Baileys engine (ElectroPrep fork)', () => {
  let ds: DataSource;
  let service: BaileysMessageStoreService;
  const saved = process.env.DROP_INBOUND_MESSAGES;
  const delivered: string[] = [];
  const typed: string[] = [];
  const edited: string[] = [];
  const reacted: string[] = [];
  const votes = jest.fn();
  const rsvps = jest.fn<void, [{ eventMessageId: string; fromMe: boolean }]>();
  let debug: jest.SpyInstance;
  let changes: jest.SpyInstance;

  const copyOf = (id: string): Promise<WAMessage | null> => service.getMessage('s1', id);
  const countRows = (): Promise<number> => ds.getRepository(BaileysStoredMessage).count();
  const logged = (action: string, msgId: string): boolean =>
    debug.mock.calls.some(([, fields]) => {
      const f = fields as { action?: string; msgId?: string } | undefined;
      return f?.action === action && f?.msgId === msgId;
    });

  function newEvents(previews?: BaileysSessionStore): BaileysEvents {
    const noop = (): void => undefined;
    const logger = createLogger('BaileysDropInboundSpec');
    debug = jest.spyOn(logger, 'debug');
    return new BaileysEvents({
      getSocket: () => ({}) as WASocket,
      getSocketOrNull: () => null,
      logger,
      loadLib: () => Promise.resolve(lib),
      getFetchDispatcher: () => undefined,
      toNeutralJid: (jid: string) => jid,
      normalizedSelfJid: () => self,
      inboundLimiter: new ConcurrencyLimiter(4),
      recordKeyLidMappings: noop,
      recordMessage: previews
        ? (
            msg: WAMessage,
            type: Parameters<BaileysSessionStore['recordMessage']>[1],
            order?: number,
            withhold?: boolean,
          ) => previews.recordMessage(msg, type, order, withhold)
        : noop,
      recordMessageEdit: previews
        ? (...args: Parameters<BaileysSessionStore['recordMessageEdit']>) => previews.recordMessageEdit(...args)
        : noop,
      nextMessageOrder: previews ? () => previews.nextMessageOrder() : undefined,
      consumeOwnSend: () => false,
      getStoredMessage: (id: string) => service.getMessage('s1', id),
      putStoredMessage: (m: WAMessage) => service.put('s1', m),
      updateStoredMessage: (id: string, change: (m: WAMessage) => WAMessage | null) => service.update('s1', id, change),
      removeStoredMessage: (id: string, keep: (m: WAMessage) => boolean) => service.remove('s1', id, keep),
      getOnMessage: () => (m: { id: string }) => void delivered.push(m.id),
      getOnMessageCreate: () => (m: { id: string }) => void typed.push(m.id),
      getOnMessageRevoked: () => noop,
      getOnMessageEdited: () => (e: { body: string }) => void edited.push(e.body),
      getOnMessageReaction: () => (r: { reaction: string }) => void reacted.push(r.reaction),
      getOnMessageAck: () => undefined,
      getOnMessageReceipt: () => undefined,
      getOnGroupEvent: () => undefined,
      getOnEventResponse: () => rsvps,
      getOnPollVote: () => votes,
      findContact: () => null,
      getOnCall: () => undefined,
      getOnPresenceUpdate: () => undefined,
      getOnCallOutcome: () => undefined,
    });
  }

  const deliver = (events: BaileysEvents, ...messages: WAMessage[]): void =>
    events.handleMessagesUpsert({ type: 'notify', messages });

  /** Delivers `change` and waits until the adapter has finished with it (processMessageChange settled). */
  async function deliverChange(events: BaileysEvents, change: WAMessage): Promise<void> {
    const before = changes.mock.calls.length;
    deliver(events, change);
    await until(() => changes.mock.calls.length > before, `the change ${change.key.id} to be processed`);
    await changes.mock.results[before].value;
    for (let i = 0; i < 5; i++) await new Promise(resolve => setImmediate(resolve));
  }

  beforeEach(async () => {
    delivered.length = 0;
    typed.length = 0;
    edited.length = 0;
    reacted.length = 0;
    votes.mockReset();
    rsvps.mockReset();
    process.env.DROP_INBOUND_MESSAGES = 'true';
    changes = jest.spyOn(
      BaileysEvents.prototype as unknown as { processMessageChange: () => Promise<void> },
      'processMessageChange',
    );
    ds = new DataSource({
      type: 'better-sqlite3',
      database: ':memory:',
      entities: [BaileysStoredMessage, Session],
      synchronize: true,
    });
    await ds.initialize();
    await ds.getRepository(Session).save(
      ds.getRepository(Session).create({
        id: 's1',
        name: 's1',
        status: SessionStatus.READY,
        phone: null,
        pushName: null,
        config: {},
        proxyUrl: null,
        proxyType: null,
        connectedAt: null,
        lastActiveAt: null,
      }),
    );
    service = new BaileysMessageStoreService(ds.getRepository(BaileysStoredMessage));
  });

  afterEach(async () => {
    changes.mockRestore();
    if (saved === undefined) delete process.env.DROP_INBOUND_MESSAGES;
    else process.env.DROP_INBOUND_MESSAGES = saved;
    await ds.destroy();
  });

  describe('isDroppedEphemeral', () => {
    it('drops what anyone else sent, status posts included, and never the account’s own', () => {
      expect(isDroppedEphemeral({ fromMe: false })).toBe(true);
      expect(isDroppedEphemeral({ fromMe: false, isStatusBroadcast: true })).toBe(true);
      expect(isDroppedEphemeral({ fromMe: true })).toBe(false);
      expect(isDroppedEphemeral({ fromMe: true, isStatusBroadcast: true })).toBe(false);
    });

    it.each([['false'], ['TRUE'], [undefined]])('keeps the upstream rule when the flag is %s', value => {
      if (value === undefined) delete process.env.DROP_INBOUND_MESSAGES;
      else process.env.DROP_INBOUND_MESSAGES = value;
      expect(isDroppedEphemeral({ fromMe: false })).toBe(false);
      expect(isDroppedEphemeral({ fromMe: false, isStatusBroadcast: true })).toBe(false);
    });
  });

  describe('the stored copy', () => {
    it('is not kept for a contact’s message or status post, which is still handed to the session', async () => {
      const events = newEvents();

      deliver(events, text('IN1', 'private question'));
      deliver(events, text('STORY1', 'a story', { remoteJid: 'status@broadcast' }));
      await until(() => delivered.length === 2, 'both to be handed on');

      expect(await copyOf('IN1')).toBeNull();
      expect(await copyOf('STORY1')).toBeNull();
      expect(await countRows()).toBe(0);
    });

    it('is kept for the account’s own message, which is announced as before', async () => {
      const events = newEvents();

      deliver(events, text('MINE1', 'our question', own));
      await until(() => typed.length === 1, 'the own message to be handed on');

      expect((await copyOf('MINE1'))?.key.id).toBe('MINE1');
      expect(delivered).toEqual([]);
    });

    it('is kept for a contact’s message while the flag is off', async () => {
      process.env.DROP_INBOUND_MESSAGES = 'false';
      const events = newEvents();

      deliver(events, text('IN1', 'private question'));
      await until(() => delivered.length === 1, 'the message to be handed on');

      expect((await copyOf('IN1'))?.key.id).toBe('IN1');
    });
  });

  describe('media', () => {
    const photo = (id: string, key: Record<string, unknown> = {}): WAMessage =>
      received(
        id,
        { imageMessage: { url: 'https://mmg.whatsapp.net/v/photo.enc', mimetype: 'image/jpeg', fileLength: 3 } },
        key,
      );
    const download = jest.mocked(lib.downloadMediaMessage);

    beforeEach(() => {
      download.mockReset();
      download.mockImplementation((() =>
        Promise.resolve(
          (async function* () {
            await Promise.resolve();
            yield Buffer.from('abc');
          })(),
        )) as never);
    });

    it('of a contact’s message is neither planned nor fetched', async () => {
      const events = newEvents();

      expect(events.plannedMediaDownload(lib, photo('PHOTO1'))).toBe(false);
      deliver(events, photo('PHOTO1'));
      await until(() => delivered.length === 1, 'the message to be handed on');

      expect(download).not.toHaveBeenCalled();
    });

    it('of the account’s own message is still planned', () => {
      expect(newEvents().plannedMediaDownload(lib, photo('PHOTO2', own))).toBe(true);
    });

    it('of a contact’s message is fetched while the flag is off', async () => {
      process.env.DROP_INBOUND_MESSAGES = 'false';
      const events = newEvents();

      expect(events.plannedMediaDownload(lib, photo('PHOTO1'))).toBe(true);
      deliver(events, photo('PHOTO1'));
      await until(() => delivered.length === 1, 'the message to be handed on');

      expect(download).toHaveBeenCalledTimes(1);
    });
  });

  describe('the chat preview', () => {
    const chatRow = (previews: BaileysSessionStore) => previews.listChats().find(chat => chat.id === group);

    it('holds no text of a contact’s message, and the account’s own text as before', async () => {
      const previews = new BaileysSessionStore(undefined, 's1');
      const events = newEvents(previews);

      deliver(events, text('IN1', 'private question'));
      await until(() => delivered.length === 1, 'the message to be handed on');
      expect(chatRow(previews)?.lastMessage).toBe('');
      // Still the key a read receipt answers.
      expect(previews.lastInboundMessage(group)?.key.id).toBe('IN1');

      deliver(events, { ...text('MINE1', 'our answer', own), messageTimestamp: 1_786_000_100 });
      await until(() => typed.length === 1, 'the own message to be handed on');
      expect(chatRow(previews)?.lastMessage).toBe('our answer');
    });

    it('holds the contact’s text while the flag is off', async () => {
      process.env.DROP_INBOUND_MESSAGES = 'false';
      const previews = new BaileysSessionStore(undefined, 's1');
      const events = newEvents(previews);

      deliver(events, text('IN1', 'private question'));
      await until(() => delivered.length === 1, 'the message to be handed on');

      expect(chatRow(previews)?.lastMessage).toBe('private question');
    });

    it('is not given a contact’s edit', async () => {
      const previews = new BaileysSessionStore(undefined, 's1');
      const events = newEvents(previews);
      deliver(events, text('IN1', 'private question'));
      await until(() => delivered.length === 1, 'the message to be handed on');

      await deliverChange(events, edit('EDIT1', 'IN1', 'edited question'));

      expect(chatRow(previews)?.lastMessage).toBe('');
      expect(edited).toEqual([]);
    });
  });

  describe('edits and reactions', () => {
    it('of a contact are neither applied nor announced', async () => {
      const events = newEvents();
      deliver(events, text('MINE1', 'our question', own));
      await until(() => typed.length === 1, 'the own message to be handed on');
      await copyOf('MINE1');

      await deliverChange(events, reaction('REACT1', 'MINE1', 'thumbs up'));
      await deliverChange(events, edit('EDIT1', 'C1', 'edited text'));

      expect(reacted).toEqual([]);
      expect(edited).toEqual([]);
      expect(await countRows()).toBe(1);
    });

    it('of the account itself are applied and announced as before', async () => {
      const events = newEvents();
      deliver(events, text('MINE1', 'our question', own));
      await until(() => typed.length === 1, 'the own message to be handed on');
      await copyOf('MINE1');

      await deliverChange(events, edit('EDIT2', 'MINE1', 'our corrected question', own));
      await deliverChange(events, reaction('REACT2', 'MINE1', 'heart', own));

      expect(edited).toEqual(['our corrected question']);
      expect(reacted).toEqual(['heart']);
      const stored = await copyOf('MINE1');
      expect(stored?.message?.extendedTextMessage?.text).toBe('our corrected question');
    });

    it('of a contact are announced while the flag is off', async () => {
      process.env.DROP_INBOUND_MESSAGES = 'false';
      const events = newEvents();
      deliver(events, text('C1', 'their message'));
      await until(() => delivered.length === 1, 'the message to be handed on');
      await copyOf('C1');

      await deliverChange(events, edit('EDIT1', 'C1', 'edited text'));
      await deliverChange(events, reaction('REACT1', 'C1', 'thumbs up'));

      expect(edited).toEqual(['edited text']);
      expect(reacted).toEqual(['thumbs up']);
    });

    it.each([
      ['on', 'true', false],
      ['off', 'false', true],
    ])('of a contact, encrypted, are decrypted only while the flag is %s', async (_when, value, decrypted) => {
      process.env.DROP_INBOUND_MESSAGES = value;
      const reveal = jest.spyOn(
        BaileysEvents.prototype as unknown as { revealEncryptedModification: () => Promise<unknown> },
        'revealEncryptedModification',
      );
      try {
        const events = newEvents();
        deliver(
          events,
          received('ENC1', {
            secretEncryptedMessage: {
              targetMessageKey: { id: 'MINE1', remoteJid: group, fromMe: true },
              encPayload: Buffer.alloc(32),
              encIv: Buffer.alloc(12),
              secretEncType: 2,
            },
          }),
        );
        await until(() => logged('baileys_drop_non_content', 'ENC1'), 'the encrypted change to be dropped');

        expect(reveal).toHaveBeenCalledTimes(decrypted ? 1 : 0);
        expect(edited).toEqual([]);
      } finally {
        reveal.mockRestore();
      }
    });
  });

  describe('poll votes', () => {
    const vote = (id: string, key: Record<string, unknown> = {}): WAMessage =>
      received(
        id,
        { pollUpdateMessage: { pollCreationMessageKey: { id: 'POLL1', remoteJid: group, fromMe: true } } },
        key,
      );

    it.each([
      ['a contact, flag on', 'true', {}, false],
      ['a contact, flag off', 'false', {}, true],
      ['the account, flag on', 'true', own, true],
    ])('of %s are read: %s', async (_who, value, key, read) => {
      process.env.DROP_INBOUND_MESSAGES = value;
      const events = newEvents();

      deliver(events, vote('VOTE1', key));
      await until(() => logged('baileys_drop_non_content', 'VOTE1'), 'the vote message to be dropped');

      // This vote carries no ciphertext, so a read of it stops at the first check, which logs.
      expect(logged('baileys_poll_vote_unreadable', 'VOTE1')).toBe(read);
      expect(votes).not.toHaveBeenCalled();
    });
  });

  describe('event RSVPs', () => {
    const rsvp = (fromMe: boolean) => ({
      key: { id: 'EVT1', remoteJid: group, fromMe: true },
      update: {
        eventResponses: [
          {
            eventResponseMessageKey: fromMe
              ? { id: 'R1', remoteJid: group, fromMe: true }
              : { id: 'R1', remoteJid: group, participant: author, fromMe: false },
            senderTimestampMs: 1_786_000_000_000,
            response: { response: 1 },
          },
        ],
      },
    });
    const settle = async (): Promise<void> => {
      for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve));
    };

    it('of a contact are not reported', async () => {
      newEvents().handleMessagesUpdate([rsvp(false)]);
      await settle();
      expect(rsvps).not.toHaveBeenCalled();
    });

    it('of the account itself are reported', async () => {
      newEvents().handleMessagesUpdate([rsvp(true)]);
      await until(() => rsvps.mock.calls.length === 1, 'the own RSVP to be reported');
      expect(rsvps.mock.calls[0][0]).toMatchObject({ eventMessageId: 'EVT1', fromMe: true });
    });

    it('of a contact are reported while the flag is off', async () => {
      process.env.DROP_INBOUND_MESSAGES = 'false';
      newEvents().handleMessagesUpdate([rsvp(false)]);
      await until(() => rsvps.mock.calls.length === 1, 'the RSVP to be reported');
      expect(rsvps.mock.calls[0][0]).toMatchObject({ eventMessageId: 'EVT1', fromMe: false });
    });
  });

  describe('history sync', () => {
    function history(upsertContacts: jest.Mock, onHistory: jest.Mock): BaileysHistory {
      const previews = new BaileysSessionStore(undefined, 's1');
      return new BaileysHistory({
        getSocket: () => ({}) as WASocket,
        logger: createLogger('BaileysDropInboundSpec'),
        loadLib: () => Promise.resolve(lib),
        normalizedSelfJid: () => self,
        toNeutralJid: (jid: string) => previews.toNeutralJid(jid),
        toEngineJid: (jid: string) => previews.toEngineJid(jid),
        extractEphemeralDuration: (msg: WAMessage) => previews.extractEphemeralDuration(msg),
        recordMessage: (
          msg: WAMessage,
          type: Parameters<BaileysSessionStore['recordMessage']>[1],
          order?: number,
          withhold?: boolean,
        ) => previews.recordMessage(msg, type, order, withhold),
        recordMessageEdit: () => undefined,
        upsertContacts,
        getOnHistoryMessages: () => onHistory,
        getStoredWriteGeneration: () => 0,
      } as unknown as BaileysHistoryHost);
    }

    it.each([
      ['on', 'true', false],
      ['off', 'false', true],
    ])('takes a sender’s name from their messages only while the flag is %s', async (_when, value, harvested) => {
      process.env.DROP_INBOUND_MESSAGES = value;
      const upsertContacts = jest.fn();
      const onHistory = jest.fn(() => Promise.resolve([]));

      await history(upsertContacts, onHistory).captureHistoryMessages([text('IN1', 'private question')]);

      expect(upsertContacts).toHaveBeenCalledTimes(harvested ? 1 : 0);
      // The session's history projector decides what is persisted (message-history-projector.spec.ts).
      expect(onHistory).toHaveBeenCalledTimes(1);
    });
  });

  describe('a chat update carrying its last message', () => {
    const chats = (store: BaileysSessionStore) => (store as unknown as { chats: { get(id: string): Chat } }).chats;
    const update = (): Partial<Chat> => ({
      id: group,
      conversationTimestamp: 1_786_000_000,
      unreadCount: 1,
      messages: [{ message: text('IN1', 'private question') }],
    });

    it('keeps no copy of the message on the chat record', () => {
      const store = new BaileysSessionStore(undefined, 's1');
      store.upsertChats([update()]);
      expect(chats(store).get(group)).toBeDefined();
      expect(chats(store).get(group).messages).toBeUndefined();
    });

    it('keeps it while the flag is off', () => {
      process.env.DROP_INBOUND_MESSAGES = 'false';
      const store = new BaileysSessionStore(undefined, 's1');
      store.upsertChats([update()]);
      expect(chats(store).get(group).messages).toHaveLength(1);
    });
  });
});
