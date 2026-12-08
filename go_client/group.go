package main

import (
	"context"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type workerPolicyRetryGate struct {
	mu           sync.Mutex
	blockedUntil time.Time
	round        int
}

func workerPolicyRetryDelay(round int) time.Duration {
	if round < 1 {
		round = 1
	}
	delay := time.Duration(3+round*2) * time.Second
	if delay > 15*time.Second {
		return 15 * time.Second
	}
	return delay
}

func (g *workerPolicyRetryGate) wait(ctx context.Context, workerID int) (bool, int, error) {
	g.mu.Lock()
	now := time.Now()
	startedRound := !now.Before(g.blockedUntil)
	if startedRound {
		g.round++
		g.blockedUntil = now.Add(workerPolicyRetryDelay(g.round))
	}
	round := g.round
	retryAt := g.blockedUntil.Add(time.Duration(workerID%workersPerGroup) * 250 * time.Millisecond)
	g.mu.Unlock()

	wait := time.Until(retryAt)
	if wait <= 0 {
		return startedRound, round, nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return startedRound, round, nil
	case <-ctx.Done():
		return startedRound, round, ctx.Err()
	}
}

func (g *workerPolicyRetryGate) reset() {
	g.mu.Lock()
	g.blockedUntil = time.Time{}
	g.round = 0
	g.mu.Unlock()
}

type turnCapacityRetryGate struct {
	mu           sync.Mutex
	blockedUntil time.Time
	round        int
}

func turnCapacityRetryDelay(round int) time.Duration {
	switch {
	case round <= 1:
		return 3 * time.Second
	case round == 2:
		return 6 * time.Second
	case round == 3:
		return 12 * time.Second
	default:
		return 20 * time.Second
	}
}

func (g *turnCapacityRetryGate) wait(ctx context.Context, workerID int) (bool, int, error) {
	g.mu.Lock()
	now := time.Now()
	startedRound := !now.Before(g.blockedUntil)
	if startedRound {
		g.round++
		g.blockedUntil = now.Add(turnCapacityRetryDelay(g.round))
	}
	round := g.round
	retryAt := g.blockedUntil.Add(time.Duration(workerID%workersPerGroup) * turnCapacityRetrySlot)
	g.mu.Unlock()

	wait := time.Until(retryAt)
	if wait <= 0 {
		return startedRound, round, nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return startedRound, round, nil
	case <-ctx.Done():
		return startedRound, round, ctx.Err()
	}
}

func (g *turnCapacityRetryGate) reset() {
	g.mu.Lock()
	g.blockedUntil = time.Time{}
	g.round = 0
	g.mu.Unlock()
}

type configFirstStartGate struct {
	enabled bool
	ready   chan struct{}
	once    sync.Once
}

func newConfigFirstStartGate(enabled bool) *configFirstStartGate {
	gate := &configFirstStartGate{enabled: enabled}
	if enabled {
		gate.ready = make(chan struct{})
	}
	return gate
}

func (g *configFirstStartGate) wait(ctx context.Context, configWorker bool) error {
	if g == nil || !g.enabled || configWorker {
		return nil
	}
	select {
	case <-g.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *configFirstStartGate) release() {
	if g == nil || !g.enabled {
		return
	}
	g.once.Do(func() {
		close(g.ready)
	})
}

// WorkerGroup runs a group of workers sharing one set of TURN credentials.
func WorkerGroup(
	ctx context.Context,
	cancel context.CancelFunc,
	groupID int,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	workerIDs []int,
	requestedWorkers int,
	pauseFlag *int32,
	deviceID, password, deviceInfo, transportSession string,
	stats *Stats,
	turnStreamFirst bool,
	configStartGate *configFirstStartGate,
	workerStarts *startPacer,
	credentialRequests *credentialRequestGate,
	waitForPrimaryCredentials <-chan struct{},
	signalPrimaryCredentials chan<- struct{},
) {
	var configSent int32
	if !getConfig {
		configSent = 1
	}
	for atomic.LoadInt32(pauseFlag) != 0 {
		if ctx.Err() != nil {
			return
		}
		time.Sleep(1 * time.Second)
	}
	if waitForPrimaryCredentials != nil {
		select {
		case <-waitForPrimaryCredentials:
		case <-ctx.Done():
			return
		}
	}

	if tp.Auto != nil {
		if err := configStartGate.wait(ctx, getConfig); err != nil {
			return
		}
	}
	log.Printf("[ГРУППА #%d] Запрос гостевых реквизитов ВК Teams", groupID)

	fetchCredentials := func() credentialFetchResult {
		fetch := func() credentialFetchResult {
			if tp.Auto != nil {
				if err := tp.Auto.waitAvailable(ctx); err != nil {
					return credentialFetchResult{err: err}
				}
			}
			return credentialRequests.fetch(ctx, func() (string, string, []string, error) {
				return GetCreds(ctx, groupID)
			})
		}
		return retryTeamsCredentials(ctx, fetch, waitTeamsRetry)
	}
	credentials := fetchCredentials()
	user, pass, turnURLs, err := credentials.user, credentials.pass, credentials.turnURLs, credentials.err
	if signalPrimaryCredentials != nil {
		close(signalPrimaryCredentials)
	}
	if err != nil && getConfig {
		log.Printf("[ГРУППА #%d] Стартовые креды не получены: %v; завершаем запуск для чистого повтора", groupID, err)
		cancel()
		return
	}
	if err != nil {
		for attempt := 2; err != nil; attempt++ {
			if isTerminalGroupCredentialError(err) {
				log.Printf("[ГРУППА #%d] Креды недоступны без восстановления: %v", groupID, err)
				return
			}
			delay := groupCredentialRetryDelay()
			log.Printf("[ГРУППА #%d] Креды пока не получены: повтор %d через %v", groupID, attempt, delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			credentials = fetchCredentials()
			user, pass, turnURLs, err = credentials.user, credentials.pass, credentials.turnURLs, credentials.err
		}
	}
	credsState := newGroupCredentialsState(Credentials{
		User:     user,
		Pass:     pass,
		TurnURLs: turnURLs,
	})

	initialCreds, _ := credsState.snapshot()
	log.Printf("[ГРУППА #%d] Креды OK, TURN: %v, %d воркеров", groupID, initialCreds.TurnURLs, len(workerIDs))

	var configRequestInFlight int32
	var wg sync.WaitGroup
	var refreshMu sync.Mutex
	var lastCredRefresh atomic.Int64
	var policyRetryGate workerPolicyRetryGate
	var turnCapacityGate turnCapacityRetryGate

	refreshCreds := func(reason string, failedRevision uint64) credentialRefreshResult {
		refreshMu.Lock()
		defer refreshMu.Unlock()
		if !credsState.isCurrent(failedRevision) {
			log.Printf("[TURN] Креды уже заменены после этой попытки, используем актуальные (%s)", reason)
			return credentialRefreshSuperseded
		}

		now := time.Now().Unix()
		last := lastCredRefresh.Load()
		if last > 0 && now-last < 15 {
			log.Printf("[TURN] Креды уже обновлялись %d сек назад, ждём следующий retry (%s)", now-last, reason)
			return credentialRefreshNone
		}

		if activeTeams != nil {
			failed, _ := credsState.snapshot()
			if err := activeTeams.rejectCredentials(ctx, groupID, failed.User, failed.Pass); err != nil {
				reportTeamsFailure(err, groupID)
				return credentialRefreshNone
			}
		}
		credentials := fetchCredentials()
		if credentials.err != nil {
			log.Printf("[TURN] Не удалось обновить креды после %s: %v", reason, credentials.err)
			return credentialRefreshNone
		}

		replaced := credsState.replaceIfCurrent(failedRevision, Credentials{
			User:     credentials.user,
			Pass:     credentials.pass,
			TurnURLs: credentials.turnURLs,
		})
		if !replaced {
			log.Printf("[TURN] Креды уже заменены во время обновления, используем актуальные (%s)", reason)
			return credentialRefreshSuperseded
		}
		lastCredRefresh.Store(time.Now().Unix())
		log.Printf("[TURN] Креды обновлены после %s, TURN urls=%d", reason, len(credentials.turnURLs))
		return credentialRefreshApplied
	}

	for i, wid := range workerIDs {
		wg.Add(1)
		go func(workerIndex, wid int) {
			defer wg.Done()

			if err := configStartGate.wait(ctx, getConfig && workerIndex == 0); err != nil {
				return
			}
			if err := workerStarts.wait(ctx); err != nil {
				return
			}

			shouldGetConfig := getConfig
			attempt := 0
			turnCandidateRetry := 0

			for {
				if ctx.Err() != nil {
					return
				}

				getConf := false
				if shouldGetConfig && atomic.LoadInt32(&configSent) == 0 {
					getConf = atomic.CompareAndSwapInt32(&configRequestInFlight, 0, 1)
				}
				var cc chan<- string
				if getConf {
					cc = configCh
				}
				requireConfig := configStartGate.enabled && getConf
				var onConfigDelivered func()
				if requireConfig {
					onConfigDelivered = func() {
						atomic.StoreInt32(&configSent, 1)
						configStartGate.release()
						log.Printf("[ГРУППА #%d] Новое подключение зарегистрировано; запускаем остальные воркеры", groupID)
					}
				}

				credsSnapshot, credsRevision := credsState.snapshot()

				configDelivered, sessErr := RunSession(ctx, tp, peer, d, localPort,
					getConf, cc, requireConfig, onConfigDelivered, wid, &credsSnapshot,
					deviceID, password, deviceInfo,
					transportSession, stats, turnStreamFirst, turnCandidateRetry,
					turnCapacityGate.reset)
				refreshResult := credentialRefreshNone

				if getConf {
					if configDelivered {
						atomic.StoreInt32(&configSent, 1)
					} else {
						atomic.StoreInt32(&configRequestInFlight, 0)
					}
				}

				if sessErr != nil {
					if ctx.Err() != nil {
						return
					}
					if errors.Is(sessErr, errWorkerWakeReauthentication) {
						continue
					}
					if shouldRotateTurnCandidateAfterSessionError(sessErr) {
						turnCandidateRetry++
					}
					if maxWorkers, limited := workerPolicyLimit(sessErr); limited {
						if shouldRetryWorkerPolicy(maxWorkers, requestedWorkers) {
							startedRound, round, waitErr := policyRetryGate.wait(ctx, wid)
							if startedRound && (round == 1 || round%6 == 0) {
								log.Printf(
									"[МОЩНОСТЬ] Лимит временно занят другими потоками этого доступа (максимум: %d); повторяем подключение",
									maxWorkers,
								)
							}
							if waitErr != nil {
								return
							}
							continue
						}
						log.Printf(
							"[МОЩНОСТЬ] Сервер остановил лишний поток согласно ограничению доступа (максимум: %d)",
							maxWorkers,
						)
						return
					}
					policyRetryGate.reset()
					errStr := sessErr.Error()
					errStrLower := strings.ToLower(errStr)

					turnCredRefreshNeeded := teamsTURNRequiresRenewal(sessErr)
					turnCapacityLimited := isTURNCapacityError(sessErr)

					if strings.Contains(errStr, "FATAL_AUTH") || strings.Contains(errStr, "FATAL_TRANSPORT") {
						log.Printf("[ВОРКЕР #%d] Фатальная ошибка: %s", wid, errStr)
						if strings.Contains(errStr, "FATAL_TRANSPORT") {
							cancel()
						}
						return
					}

					attempt++
					if turnCredRefreshNeeded {
						log.Printf("[ВОРКЕР #%d] [TURN] Ошибка allocation/кредов, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshResult = refreshCreds("TURN allocation error", credsRevision)
					} else if turnCapacityLimited {
						startedRound, round, waitErr := turnCapacityGate.wait(ctx, wid)
						if startedRound {
							log.Printf("[ВОРКЕР #%d] [TURN] Узел временно ограничил новые allocation; снижаем темп повторов (раунд %d), креды сохранены: %s", wid, round, errStr)
						}
						if waitErr != nil {
							return
						}
						continue
					} else {
						log.Printf("[ВОРКЕР #%d] Ошибка (попытка %d): %s", wid, attempt, errStr)
					}
					if refreshResult == credentialRefreshApplied ||
						refreshResult == credentialRefreshSuperseded {
						turnCandidateRetry = 0
					}

					isStunDeath := strings.Contains(errStrLower, "error 29") ||
						strings.Contains(errStrLower, "cannot create socket")
					if isStunDeath {
						log.Printf("[ВОРКЕР #%d] Невосстановимая TURN/STUN ошибка, завершение: %s", wid, errStr)
						return
					}
				}

				if ctx.Err() != nil {
					return
				}

				retryDelay := workerRetryDelayAfterCredentialRefresh(sessErr, refreshResult, workerIndex)
				select {
				case <-time.After(retryDelay):
				case <-ctx.Done():
					return
				}
			}
		}(i, wid)
	}

	wg.Wait()
	log.Printf("[ГРУППА #%d] Все воркеры группы завершились.", groupID)
}
